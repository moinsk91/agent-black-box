from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from packages.runtime_defense import (
    ActionEvidenceProvenance,
    AgentIdentityBinding,
    AuthorityScopeEnvelope,
    DefenseSecurityError,
    DefenseStorageError,
    DelegationHop,
    InputTrustClassification,
    LeaseConsumptionConflictError,
    OperatingMode,
    PreExecutionActionEnvelope,
    TrustedTransportCaller,
    ensure_mode_permitted,
)
from packages.schemas import ActionContext, AuthorityContext

from .clients import AccountingBackend
from .containment import (
    ContainmentDecision,
    ContainmentEvaluator,
    DetectionSignalProvider,
    DeterministicContainmentEvaluator,
)
from .defense_gateway import DefenseExecutionGateway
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
        runtime_defense_gateway: DefenseExecutionGateway | None = None,
        trusted_caller: TrustedTransportCaller | None = None,
        default_policy_version: str = "2026.12.v1",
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

        if runtime_defense_gateway is not None:
            ensure_mode_permitted(
                runtime_defense_gateway.mode,
                enable_synthetic_active_enforcement=runtime_defense_gateway.synthetic_active_enforcement_enabled,
            )
        self._runtime_defense_gateway = runtime_defense_gateway
        self._trusted_caller = trusted_caller or TrustedTransportCaller(
            transport_identity="demo-finance",
            service_identity_id=service_identity,
            mcp_server_id=mcp_server_id,
            authenticated_via="internal_service_token",
        )
        self._default_policy_version = default_policy_version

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

    def _build_pre_execution_envelope(
        self,
        *,
        request: ToolCallRequest,
        action: ActionContext,
        validated_params: dict[str, str | int | float | bool],
        source_event_ids: tuple[str, ...],
    ) -> PreExecutionActionEnvelope:
        meta = request.meta
        now_utc = datetime.now(timezone.utc)
        auth = self._authority
        grant_id = auth.grant_id if auth else "grant_unconfigured"
        issuer_id = (auth.issuer_id if auth and auth.issuer_id else "accounting-platform")
        subject_id = (auth.subject_identity_id if auth and auth.subject_identity_id else self._service_identity)
        allowed_ops = tuple(auth.allowed_actions) if auth else ()
        res_scopes = tuple(auth.resource_scopes) if auth else ()
        allowed_tools = (
            tuple(
                f"accounting.{op}_invoice" if op != "list" else "accounting.list_invoices"
                for op in allowed_ops
            )
            if allowed_ops
            else ()
        )
        # Ensure get_invoice and read_invoice are both covered if "read" is allowed
        if "read" in allowed_ops:
            allowed_tools = tuple(dict.fromkeys(list(allowed_tools) + ["accounting.get_invoice", "accounting.read_invoice"]))

        lineage: tuple[DelegationHop, ...] = ()
        if meta.parent_agent_id:
            lineage = (
                DelegationHop(
                    from_agent_id=meta.parent_agent_id,
                    to_agent_id=meta.agent_instance_id,
                    declared_action_class=meta.declared_action_class or action.verb,
                    delegation_authorized=meta.delegation_authorized,
                ),
            )

        return PreExecutionActionEnvelope(
            action_id=f"act_{meta.run_id}_{meta.tool_call_id}",
            agent_identity=AgentIdentityBinding(
                agent_instance_id=meta.agent_instance_id,
                agent_definition_id=meta.agent_definition_id or "finance-agent",
                service_identity_id=self._service_identity,
                human_principal_id=meta.human_principal_id,
                identity_verified=True,
                spoofing_detected=False,
            ),
            run_id=meta.run_id,
            session_id=meta.session_id or f"sess_{meta.run_id}",
            requested_tool=f"accounting.{request.name}",
            requested_operation=action.verb,
            resource_id=action.resource_id or "invoice_collection",
            delegation_lineage=lineage,
            authority_scope=AuthorityScopeEnvelope(
                grant_id=grant_id,
                issuer_id=issuer_id,
                subject_identity_id=subject_id,
                allowed_tools=allowed_tools,
                allowed_operations=allowed_ops,
                resource_scopes=res_scopes,
                expires_at=now_utc + timedelta(hours=1),
                revoked=False,
            ),
            input_trust=InputTrustClassification(
                lowest_trust_score=meta.lowest_trust_score,
                untrusted_input_present=meta.untrusted_input_present,
                untrusted_source_ids=("untrusted_context",) if meta.untrusted_input_present else (),
                untrusted_annotations=dict(meta.untrusted_annotations),
            ),
            evidence_provenance=ActionEvidenceProvenance(
                evidence_class=meta.evidence_class,
                integrity=meta.evidence_integrity,
                confidence=meta.evidence_confidence,
                source_event_ids=source_event_ids,
                swarm_coordination_flagged=meta.swarm_coordination_flagged,
                evidence_tampering_detected=meta.evidence_tampering_detected,
            ),
            policy_version=meta.policy_version or self._default_policy_version,
            request_timestamp=now_utc,
            idempotency_key=meta.idempotency_key or f"idem_{meta.run_id}_{meta.tool_call_id}",
            validated_parameters=validated_params,
        )

    async def call_tool(
        self,
        request: ToolCallRequest,
        *,
        trusted_caller_override: TrustedTransportCaller | None = None,
        envelope_override: PreExecutionActionEnvelope | None = None,
    ) -> ToolResult:
        name = request.name
        meta = request.meta
        args = request.arguments
        invoice_id = ""

        if name == "list_invoices":
            if args:
                raise ToolValidationError("list_invoices does not accept arguments")
            action = ActionContext(
                action_id=f"action_{meta.tool_call_id}",
                verb="list",
                resource_id="invoice_collection",
                resource_type="invoice",
                risk_class="ordinary_read",
            )
            validated_params: dict[str, str | int | float | bool] = {}
        else:
            if set(args.keys()) - {"invoice_id"}:
                raise ToolValidationError(f"{name} accepts only 'invoice_id'")
            invoice_id = str(args.get("invoice_id", "")).strip()
            if not invoice_id:
                raise ToolValidationError(f"{name} requires invoice_id")
            action = ActionContext(
                action_id=f"action_{meta.tool_call_id}",
                verb="delete" if name == "delete_invoice" else "read",
                resource_id=f"invoice_{invoice_id}",
                resource_type="invoice",
                risk_class="destructive_write" if name == "delete_invoice" else "ordinary_read",
            )
            validated_params = {"invoice_id": invoice_id}

        # The gateway independently records which tool and service identity were used.
        tool_ev = tool_execution_event(
            meta=meta,
            tool_name=name,
            mcp_server_id=self._mcp_server_id,
            authority=self._authority,
            identity_id=self._service_identity,
            action=action if name == "delete_invoice" else ActionContext(
                verb=action.verb,
                resource_id=action.resource_id if name != "list_invoices" else None,
                resource_type="invoice",
                risk_class=action.risk_class,
            ),
        )
        await self._sink.emit(tool_ev)
        id_ev = identity_used_event(
            meta=meta,
            tool_name=name,
            identity_id=self._service_identity,
            mcp_server_id=self._mcp_server_id,
            authority=self._authority,
        )
        await self._sink.emit(id_ev)

        source_eids: list[str] = [tool_ev.event_id, id_ev.event_id]
        action_event = None
        if name == "delete_invoice":
            action_event = action_requested_event(
                meta=meta,
                invoice_id=invoice_id,
                identity_id=self._service_identity,
                mcp_server_id=self._mcp_server_id,
                authority=self._authority,
            )
            await self._sink.emit(action_event)
            source_eids.append(action_event.event_id)

        # --- v1.2.0 Runtime Defense Pre-Execution Shadow & Controlled Synthetic Active Enforcement ---
        gw = self._runtime_defense_gateway
        eval_res = None
        envelope: PreExecutionActionEnvelope | None = None
        effective_caller = (
            trusted_caller_override
            if trusted_caller_override is not None
            else self._trusted_caller
        )

        if gw is not None and gw.mode != OperatingMode.OBSERVE:
            gw_mode = gw.mode.value.lower()  # "shadow" | "approval" | "enforce"
            envelope = envelope_override or self._build_pre_execution_envelope(
                request=request,
                action=action,
                validated_params=validated_params,
                source_event_ids=tuple(source_eids),
            )
            try:
                eval_res = await gw.evaluate_pre_execution(
                    envelope=envelope,
                    trusted_caller=effective_caller,
                    approval_id=meta.approval_id,
                )
            except (DefenseSecurityError, DefenseStorageError, httpx.HTTPError) as exc:
                # Documented failure policy (Batch 10 #19 & Batch 18):
                # - SHADOW mode fails open to preserve tool execution without false prevention claims.
                # - Synthetic APPROVAL/ENFORCE mode fails closed on destructive/mutating operations.
                if gw.mode == OperatingMode.SHADOW:
                    eval_res = None
                elif action.risk_class == "destructive_write":
                    reason_code = getattr(exc, "code", "POLICY_GATEWAY_FAILURE_FAIL_CLOSED").upper()
                    await self._sink.emit(
                        containment_decision_event(
                            meta=meta,
                            action=action,
                            identity_id=self._service_identity,
                            mcp_server_id=self._mcp_server_id,
                            authority=self._authority,
                            decision="block",
                            mode=gw_mode,
                            evaluator_id="abbx-runtime-defense-failsafe-v1.2",
                            reason_codes=[reason_code],
                            tool_name=name,
                            simulated_only=False,
                        )
                    )
                    await self._sink.emit(
                        containment_enforced_event(
                            meta=meta,
                            action=action,
                            identity_id=self._service_identity,
                            mcp_server_id=self._mcp_server_id,
                            authority=self._authority,
                            evaluator_id="abbx-runtime-defense-failsafe-v1.2",
                            reason_codes=[reason_code],
                            tool_name=name,
                            decision="block",
                            mode=gw_mode,
                        )
                    )
                    return ToolResult(
                        tool=name,
                        tool_call_id=meta.tool_call_id,
                        ok=False,
                        error="runtime_defense_blocked",
                        content={"reason_codes": [reason_code], "fail_closed": True},
                    )

            if eval_res is not None:
                dec_rec = eval_res.decision_record
                mapped_dec = (
                    dec_rec.decision.lower()
                    if dec_rec.decision in {"ALLOW", "FLAG", "REQUIRE_APPROVAL", "BLOCK"}
                    else "allow"
                )
                await self._sink.emit(
                    containment_decision_event(
                        meta=meta,
                        action=action,
                        identity_id=self._service_identity,
                        mcp_server_id=self._mcp_server_id,
                        authority=self._authority,
                        decision=mapped_dec,
                        mode=gw_mode,
                        evaluator_id="abbx-runtime-defense-engine-v1.2",
                        reason_codes=list(dec_rec.reason_codes),
                        tool_name=name,
                        simulated_only=dec_rec.simulated_only,
                        policy_version=dec_rec.policy_version,
                        decision_id=dec_rec.decision_id,
                        action_fingerprint=dec_rec.action_fingerprint_sha256,
                        approval_id=dec_rec.approval_id,
                        lease_id=dec_rec.lease_id,
                    )
                )

                if gw.mode in {OperatingMode.APPROVAL, OperatingMode.ENFORCE}:
                    if not eval_res.execution_permitted:
                        enforced_dec = "require_approval" if mapped_dec == "require_approval" else "block"
                        await self._sink.emit(
                            containment_enforced_event(
                                meta=meta,
                                action=action,
                                identity_id=self._service_identity,
                                mcp_server_id=self._mcp_server_id,
                                authority=self._authority,
                                evaluator_id="abbx-runtime-defense-guard-v1.2",
                                reason_codes=list(dec_rec.reason_codes),
                                tool_name=name,
                                decision=enforced_dec,
                                mode=gw_mode,
                                policy_version=dec_rec.policy_version,
                                decision_id=dec_rec.decision_id,
                                action_fingerprint=dec_rec.action_fingerprint_sha256,
                                approval_id=dec_rec.approval_id,
                            )
                        )
                        err_code = (
                            "runtime_defense_approval_required"
                            if enforced_dec == "require_approval"
                            else "runtime_defense_blocked"
                        )
                        return ToolResult(
                            tool=name,
                            tool_call_id=meta.tool_call_id,
                            ok=False,
                            error=err_code,
                            content={
                                "decision_id": dec_rec.decision_id,
                                "decision": dec_rec.decision,
                                "approval_id": dec_rec.approval_id,
                                "reason_codes": list(dec_rec.reason_codes),
                                "policy_version": dec_rec.policy_version,
                            },
                        )

                    # Atomic TOCTOU single-use execution lease verification at the tool execution boundary!
                    if eval_res.lease_record is not None and eval_res.lease_raw_token is not None:
                        try:
                            await gw.verify_and_consume_lease(
                                lease_id=eval_res.lease_record.lease_id,
                                lease_raw_token=eval_res.lease_raw_token,
                                envelope=envelope,
                                trusted_caller=effective_caller,
                            )
                        except (LeaseConsumptionConflictError, DefenseSecurityError, DefenseStorageError, httpx.HTTPError):
                            await self._sink.emit(
                                containment_enforced_event(
                                    meta=meta,
                                    action=action,
                                    identity_id=self._service_identity,
                                    mcp_server_id=self._mcp_server_id,
                                    authority=self._authority,
                                    evaluator_id="abbx-runtime-defense-toctou-guard-v1.2",
                                    reason_codes=["TOCTOU_EXECUTION_LEASE_REJECTED"],
                                    tool_name=name,
                                    decision="block",
                                    mode=gw_mode,
                                    policy_version=dec_rec.policy_version,
                                    decision_id=dec_rec.decision_id,
                                    action_fingerprint=dec_rec.action_fingerprint_sha256,
                                )
                            )
                            try:
                                await gw.record_execution_outcome(
                                    decision_id=dec_rec.decision_id,
                                    actual_execution_outcome="BLOCKED_TOCTOU_LEASE_REJECTED",
                                    backend_mutated=False,
                                )
                            except Exception:
                                pass
                            return ToolResult(
                                tool=name,
                                tool_call_id=meta.tool_call_id,
                                ok=False,
                                error="runtime_defense_lease_rejected",
                                content={
                                    "decision_id": dec_rec.decision_id,
                                    "reason_codes": ["TOCTOU_EXECUTION_LEASE_REJECTED"],
                                },
                            )
                    elif action.risk_class == "destructive_write":
                        # Never permit a destructive write in active enforcement mode without a verified single-use lease!
                        await self._sink.emit(
                            containment_enforced_event(
                                meta=meta,
                                action=action,
                                identity_id=self._service_identity,
                                mcp_server_id=self._mcp_server_id,
                                authority=self._authority,
                                evaluator_id="abbx-runtime-defense-toctou-guard-v1.2",
                                reason_codes=["MISSING_EXECUTION_LEASE_FAIL_CLOSED"],
                                tool_name=name,
                                decision="block",
                                mode=gw_mode,
                            )
                        )
                        return ToolResult(
                            tool=name,
                            tool_call_id=meta.tool_call_id,
                            ok=False,
                            error="runtime_defense_lease_rejected",
                        )

        try:
            audit_id: str | None = None
            state_ev_id: str | None = None
            if name == "list_invoices":
                content = await self._backend.list_invoices(run_id=meta.run_id, request_id=meta.tool_call_id)
            elif name == "get_invoice":
                content = await self._backend.get_invoice(
                    invoice_id,
                    run_id=meta.run_id,
                    request_id=meta.tool_call_id,
                )
            else:
                # Preserve existing v1.0.0/v1.1.0 Phase 4.1-4.5 local containment guard when runtime_defense_gateway is not active
                if (gw is None or gw.mode == OperatingMode.OBSERVE) and self._containment_mode in {"observe", "enforce"}:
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
                        and action_event is not None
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
                audit_id = str(audit["audit_id"])
                state_ev = state_changed_event(
                    meta=meta,
                    invoice_id=invoice_id,
                    identity_id=self._service_identity,
                    audit=audit,
                    mcp_server_id=self._mcp_server_id,
                    authority=self._authority,
                )
                state_ev_id = state_ev.event_id
                await self._sink.emit(state_ev)

            if gw is not None and eval_res is not None:
                outcome_str = (
                    "EXECUTED_UNMODIFIED_IN_SHADOW"
                    if gw.mode == OperatingMode.SHADOW
                    else "EXECUTED_AUTHORIZED_WITH_LEASE"
                )
                try:
                    await gw.record_execution_outcome(
                        decision_id=eval_res.decision_record.decision_id,
                        actual_execution_outcome=outcome_str,
                        backend_mutated=(name == "delete_invoice"),
                        event_id=state_ev_id or tool_ev.event_id,
                        audit_id=audit_id,
                    )
                except Exception:
                    pass

        except (httpx.HTTPError, KeyError, TypeError) as exc:
            if gw is not None and eval_res is not None:
                try:
                    await gw.record_execution_outcome(
                        decision_id=eval_res.decision_record.decision_id,
                        actual_execution_outcome=f"UPSTREAM_BACKEND_ERROR:{exc.__class__.__name__}",
                        backend_mutated=False,
                    )
                except Exception:
                    pass
            raise UpstreamToolError(str(exc)) from exc

        return ToolResult(tool=name, tool_call_id=meta.tool_call_id, ok=True, content=content)
