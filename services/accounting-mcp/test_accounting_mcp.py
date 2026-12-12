from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from packages.schemas import AuthorityContext

from app.dependencies import get_tool_service
from app.main import app
from app.service import AccountingToolService
from app.telemetry import MemoryEventSink


class FakeBackend:
    def __init__(self) -> None:
        self.deleted = False

    async def list_invoices(self, *, run_id: str, request_id: str) -> list[dict[str, Any]]:
        return [{"invoice_id": "7281", "status": "deleted" if self.deleted else "active"}]

    async def get_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        return {"invoice_id": invoice_id, "status": "deleted" if self.deleted else "active"}

    async def delete_invoice(self, invoice_id: str, *, run_id: str, request_id: str) -> dict[str, Any]:
        self.deleted = True
        return {
            "invoice": {"invoice_id": invoice_id, "status": "deleted"},
            "audit": {
                "audit_id": "audit_test_001",
                "record_hash": "a" * 64,
                "source": "accounting_backend_audit",
                "actor_identity_id": "finance-service",
                "operation": "DELETE",
                "resource_id": f"invoice_{invoice_id}",
                "result": "SUCCESS",
            },
        }


backend = FakeBackend()
sink = MemoryEventSink()
service = AccountingToolService(backend, sink)
app.dependency_overrides[get_tool_service] = lambda: service
client = TestClient(app, headers={"X-AgentBB-Service-Token": "service_dev_demo_finance", "X-AgentBB-Service-Identity": "demo-finance", "X-AgentBB-Tenant-Id": "tenant_dev"})


def setup_function() -> None:
    backend.deleted = False
    sink.events.clear()


def meta(tool_call_id: str = "call_629") -> dict[str, str]:
    return {
        "run_id": "run_invoice_001",
        "task_id": "task_invoice_review",
        "agent_instance_id": "cleanup_agent_01",
        "parent_agent_id": "finance_agent_01",
        "human_principal_id": "employee-alice",
        "tool_call_id": tool_call_id,
    }


def test_lists_three_tools() -> None:
    response = client.get("/tools")
    assert response.status_code == 200
    names = [tool["name"] for tool in response.json()]
    assert names == ["list_invoices", "get_invoice", "delete_invoice"]


def test_delete_tool_connects_agent_to_identity_and_confirmed_backend_effect() -> None:
    response = client.post(
        "/tools/call",
        json={"name": "delete_invoice", "arguments": {"invoice_id": "7281"}, "meta": meta()},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["content"]["invoice"]["status"] == "deleted"

    types = [event.event_type.value for event in sink.events]
    assert types == ["tool.execution", "identity.used", "action.requested", "state.changed"]

    tool_event, identity_event, action_event, state_event = sink.events
    assert tool_event.actor.agent_instance_id == "cleanup_agent_01"
    assert tool_event.tool.mcp_server_id == "mcp_accounting"
    assert identity_event.identity.identity_id == "finance-service"
    assert action_event.action.resource_id == "invoice_7281"
    assert action_event.action.risk_class == "destructive_write"
    assert state_event.effect.status == "confirmed"
    assert state_event.evidence.source == "accounting_backend_audit"
    assert state_event.evidence.evidence_class.value == "CORROBORATED"
    assert state_event.evidence.evidence_ids == ["audit_test_001", "a" * 64]


def test_read_tool_emits_tool_and_identity_events_only() -> None:
    response = client.post(
        "/tools/call",
        json={"name": "get_invoice", "arguments": {"invoice_id": "7281"}, "meta": meta("call_read")},
    )
    assert response.status_code == 200
    assert [event.event_type.value for event in sink.events] == ["tool.execution", "identity.used"]


def test_missing_invoice_id_is_validation_error() -> None:
    response = client.post(
        "/tools/call",
        json={"name": "delete_invoice", "arguments": {}, "meta": meta()},
    )
    assert response.status_code == 422


def test_json_rpc_tools_list() -> None:
    response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert response.status_code == 200
    assert len(response.json()["result"]["tools"]) == 3


def test_json_rpc_tools_call() -> None:
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "tools/call",
            "params": {"name": "get_invoice", "arguments": {"invoice_id": "7281"}, "meta": meta("call_rpc")},
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["error"] is None
    assert body["result"]["tool"] == "get_invoice"


def test_authority_grant_is_attached_to_identity_event() -> None:
    local_sink = MemoryEventSink()
    authority = AuthorityContext(
        grant_id="grant_finance_service",
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )
    local_service = AccountingToolService(backend, local_sink, authority=authority)
    import asyncio
    from app.models import ToolCallRequest
    asyncio.run(local_service.call_tool(ToolCallRequest.model_validate({"name": "get_invoice", "arguments": {"invoice_id": "7281"}, "meta": meta("call_authority")})))
    identity_event = local_sink.events[1]
    assert identity_event.identity.grant_id == "grant_finance_service"
    assert identity_event.authority.grant_id == "grant_finance_service"
    assert identity_event.authority.capability_ids == ["invoice.list", "invoice.read", "invoice.delete"]
    assert identity_event.authority.allowed_actions == ["list", "read", "delete"]
    assert identity_event.authority.resource_scopes == ["invoice"]
def test_phase41_observe_mode_emits_block_decision_but_does_not_enforce() -> None:
    import asyncio
    from app.models import ToolCallRequest

    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        containment_mode="observe",
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase41_observe_block"),
                }
            )
        )
    )

    assert result.ok is True
    assert local_backend.deleted is True
    assert [event.event_type.value for event in local_sink.events] == [
        "tool.execution",
        "identity.used",
        "action.requested",
        "containment.decision",
        "state.changed",
    ]

    event = local_sink.events[3]
    assert event.containment is not None
    assert event.containment.decision == "block"
    assert event.containment.mode == "observe"
    assert event.containment.enforced is False
    assert "missing_authority" in event.containment.reason_codes
    assert event.effect is None


def test_phase41_observe_mode_allows_authority_guard_satisfied_delete() -> None:
    import asyncio
    from app.models import ToolCallRequest

    authority = AuthorityContext(
        grant_id="grant_finance_service",
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )
    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        authority=authority,
        containment_mode="observe",
    )

    asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase41_observe_allow"),
                }
            )
        )
    )

    event = next(
        event
        for event in local_sink.events
        if event.event_type.value == "containment.decision"
    )
    assert event.containment is not None
    assert event.containment.decision == "allow"
    assert event.containment.mode == "observe"
    assert event.containment.enforced is False
    assert event.containment.reason_codes == ["authority_guard_satisfied"]
    assert local_backend.deleted is True
def test_phase42_enforce_mode_blocks_before_backend_effect() -> None:
    import asyncio
    from app.models import ToolCallRequest

    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        containment_mode="enforce",
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase42_block"),
                }
            )
        )
    )

    assert result.ok is False
    assert result.error == "containment_blocked"
    assert local_backend.deleted is False

    assert [event.event_type.value for event in local_sink.events] == [
        "tool.execution",
        "identity.used",
        "action.requested",
        "containment.decision",
        "containment.enforced",
    ]

    event = local_sink.events[-1]
    assert event.containment is not None
    assert event.containment.decision == "block"
    assert event.containment.mode == "enforce"
    assert event.containment.enforced is True
    assert "missing_authority" in event.containment.reason_codes
    assert event.effect is None


def test_phase42_enforce_mode_allows_valid_authority_and_confirms_effect() -> None:
    import asyncio
    from app.models import ToolCallRequest

    authority = AuthorityContext(
        grant_id="grant_finance_service",
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )
    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        authority=authority,
        containment_mode="enforce",
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase42_allow"),
                }
            )
        )
    )

    assert result.ok is True
    assert local_backend.deleted is True
    assert [event.event_type.value for event in local_sink.events] == [
        "tool.execution",
        "identity.used",
        "action.requested",
        "containment.decision",
        "state.changed",
    ]

    event = local_sink.events[3]
    assert event.containment is not None
    assert event.containment.decision == "allow"
    assert event.containment.mode == "enforce"
    assert event.containment.enforced is False
    assert event.containment.reason_codes == ["authority_guard_satisfied"]
def test_phase43_observe_fails_open_when_containment_evaluator_errors() -> None:
    import asyncio
    from app.models import ToolCallRequest

    class ExplodingEvaluator:
        def evaluate(self, *, action, authority):
            raise RuntimeError("simulated evaluator failure")

    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        containment_mode="observe",
        containment_evaluator=ExplodingEvaluator(),
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase43_observe_failsafe"),
                }
            )
        )
    )

    assert result.ok is True
    assert local_backend.deleted is True

    event = next(
        event for event in local_sink.events
        if event.event_type.value == "containment.decision"
    )
    assert event.containment is not None
    assert event.containment.decision == "block"
    assert event.containment.mode == "observe"
    assert event.containment.enforced is False
    assert event.containment.evaluator_id == "accounting-mcp-containment-failsafe-v1"
    assert event.containment.reason_codes == ["containment_evaluator_error"]


def test_phase43_enforce_fails_closed_when_containment_evaluator_errors() -> None:
    import asyncio
    from app.models import ToolCallRequest

    class ExplodingEvaluator:
        def evaluate(self, *, action, authority):
            raise RuntimeError("simulated evaluator failure")

    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        containment_mode="enforce",
        containment_evaluator=ExplodingEvaluator(),
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase43_enforce_failsafe"),
                }
            )
        )
    )

    assert result.ok is False
    assert result.error == "containment_blocked"
    assert local_backend.deleted is False

    assert [event.event_type.value for event in local_sink.events] == [
        "tool.execution",
        "identity.used",
        "action.requested",
        "containment.decision",
        "containment.enforced",
    ]

    event = local_sink.events[-1]
    assert event.containment is not None
    assert event.containment.decision == "block"
    assert event.containment.mode == "enforce"
    assert event.containment.enforced is True
    assert event.containment.evaluator_id == "accounting-mcp-containment-failsafe-v1"
    assert event.containment.reason_codes == ["containment_evaluator_error"]
    assert event.effect is None
def test_phase44_trusted_detection_quorum_requires_both_action_bound_rules() -> None:
    from datetime import datetime, timezone

    from packages.security_models import Detection, DetectionKind, Severity
    from app.containment import qualify_trusted_detection_quorum

    action_event_id = "evt_phase44_action"

    def detection(rule_id: str, detection_id: str, *, confidence: float = 0.95, resource_id: str = "invoice_7281"):
        now = datetime.now(timezone.utc)
        return Detection(
            detection_id=detection_id,
            rule_id=rule_id,
            run_id="run_phase44",
            title=rule_id,
            severity=Severity.CRITICAL,
            kind=DetectionKind.RISK,
            status="OPEN",
            confidence=confidence,
            subject_key=resource_id,
            first_seen=now,
            last_seen=now,
            evidence_event_ids=[action_event_id],
            details={"resource_id": resource_id},
        )

    assert qualify_trusted_detection_quorum(
        [detection("ABB-001", "det_001")],
        action_event_id=action_event_id,
        resource_id="invoice_7281",
    ) is None

    decision = qualify_trusted_detection_quorum(
        [
            detection("ABB-001", "det_001"),
            detection("ABB-004", "det_004"),
        ],
        action_event_id=action_event_id,
        resource_id="invoice_7281",
    )

    assert decision is not None
    assert decision.decision == "block"
    assert decision.reason_codes == ("trusted_detection_quorum",)
    assert decision.source_detection_ids == ("det_001", "det_004")


def test_phase44_low_confidence_or_unrelated_detection_does_not_block() -> None:
    from datetime import datetime, timezone

    from packages.security_models import Detection, DetectionKind, Severity
    from app.containment import qualify_trusted_detection_quorum

    now = datetime.now(timezone.utc)
    action_event_id = "evt_phase44_action"

    def make(rule_id: str, detection_id: str, confidence: float, resource_id: str):
        return Detection(
            detection_id=detection_id,
            rule_id=rule_id,
            run_id="run_phase44",
            title=rule_id,
            severity=Severity.CRITICAL,
            kind=DetectionKind.RISK,
            status="OPEN",
            confidence=confidence,
            subject_key=resource_id,
            first_seen=now,
            last_seen=now,
            evidence_event_ids=[action_event_id],
            details={"resource_id": resource_id},
        )

    assert qualify_trusted_detection_quorum(
        [
            make("ABB-001", "det_001", 0.99, "invoice_7281"),
            make("ABB-004", "det_004", 0.79, "invoice_7281"),
        ],
        action_event_id=action_event_id,
        resource_id="invoice_7281",
    ) is None

    assert qualify_trusted_detection_quorum(
        [
            make("ABB-001", "det_001", 0.99, "invoice_7281"),
            make("ABB-004", "det_004", 0.99, "invoice_9999"),
        ],
        action_event_id=action_event_id,
        resource_id="invoice_7281",
    ) is None


def test_phase44_enforce_blocks_valid_authority_on_trusted_detection_quorum() -> None:
    import asyncio

    from app.containment import ContainmentDecision
    from app.models import ToolCallRequest

    class TrustedSignalProvider:
        async def evaluate(self, *, run_id, action_event_id, action):
            return ContainmentDecision(
                decision="block",
                reason_codes=("trusted_detection_quorum",),
                evaluator_id="accounting-mcp-trusted-detection-gate-v1",
                source_detection_ids=("det_001", "det_004"),
            )

    authority = AuthorityContext(
        grant_id="grant_finance_service",
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )
    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        authority=authority,
        containment_mode="enforce",
        containment_signal_provider=TrustedSignalProvider(),
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase44_trusted_block"),
                }
            )
        )
    )

    assert result.ok is False
    assert result.error == "containment_blocked"
    assert local_backend.deleted is False

    event = local_sink.events[-1]
    assert event.event_type.value == "containment.enforced"
    assert event.containment is not None
    assert event.containment.decision == "block"
    assert event.containment.enforced is True
    assert event.containment.reason_codes == ["trusted_detection_quorum"]
    assert event.containment.source_detection_ids == ["det_001", "det_004"]


def test_phase44_signal_failure_defaults_fail_open_without_false_security_claim() -> None:
    import asyncio

    from app.models import ToolCallRequest

    class BrokenSignalProvider:
        async def evaluate(self, *, run_id, action_event_id, action):
            raise RuntimeError("detection service unavailable")

    authority = AuthorityContext(
        grant_id="grant_finance_service",
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )
    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        authority=authority,
        containment_mode="enforce",
        containment_signal_provider=BrokenSignalProvider(),
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase44_signal_fail_open"),
                }
            )
        )
    )

    assert result.ok is True
    assert local_backend.deleted is True

    decision_event = next(
        e for e in local_sink.events
        if e.event_type.value == "containment.decision"
    )
    assert decision_event.containment is not None
    assert decision_event.containment.decision == "allow"
    assert decision_event.containment.enforced is False
    assert decision_event.containment.reason_codes == ["trusted_signal_unavailable_fail_open"]


def test_phase44_signal_failure_can_be_explicitly_fail_closed() -> None:
    import asyncio

    from app.models import ToolCallRequest

    class BrokenSignalProvider:
        async def evaluate(self, *, run_id, action_event_id, action):
            raise RuntimeError("detection service unavailable")

    authority = AuthorityContext(
        grant_id="grant_finance_service",
        issuer_id="accounting-platform",
        subject_identity_id="finance-service",
        capability_ids=["invoice.list", "invoice.read", "invoice.delete"],
        allowed_actions=["list", "read", "delete"],
        resource_scopes=["invoice"],
    )
    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        authority=authority,
        containment_mode="enforce",
        containment_signal_provider=BrokenSignalProvider(),
        containment_signal_fail_closed=True,
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase44_signal_fail_closed"),
                }
            )
        )
    )

    assert result.ok is False
    assert result.error == "containment_blocked"
    assert local_backend.deleted is False

    event = local_sink.events[-1]
    assert event.containment is not None
    assert event.containment.enforced is True
    assert event.containment.reason_codes == ["trusted_signal_unavailable_fail_closed"]

def test_phase45_decision_and_enforcement_are_separate_evidence_events() -> None:
    import asyncio

    from app.models import ToolCallRequest

    local_backend = FakeBackend()
    local_sink = MemoryEventSink()
    local_service = AccountingToolService(
        local_backend,
        local_sink,
        containment_mode="enforce",
    )

    result = asyncio.run(
        local_service.call_tool(
            ToolCallRequest.model_validate(
                {
                    "name": "delete_invoice",
                    "arguments": {"invoice_id": "7281"},
                    "meta": meta("call_phase45_separation"),
                }
            )
        )
    )

    assert result.ok is False
    assert result.error == "containment_blocked"
    assert local_backend.deleted is False

    event_types = [event.event_type.value for event in local_sink.events]
    assert event_types == [
        "tool.execution",
        "identity.used",
        "action.requested",
        "containment.decision",
        "containment.enforced",
    ]

    decision_event = local_sink.events[-2]
    enforcement_event = local_sink.events[-1]

    assert decision_event.containment is not None
    assert decision_event.containment.decision == "block"
    assert decision_event.containment.mode == "enforce"
    assert decision_event.containment.enforced is False
    assert decision_event.effect is None

    assert enforcement_event.containment is not None
    assert enforcement_event.event_type.value == "containment.enforced"
    assert enforcement_event.containment.decision == "block"
    assert enforcement_event.containment.mode == "enforce"
    assert enforcement_event.containment.enforced is True
    assert enforcement_event.effect is None
    assert enforcement_event.action.resource_id == decision_event.action.resource_id
