# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Core MCP JSON-RPC 2.0 Policy Enforcement Point (Batch 5 & Batch 6).

Supports standard Model Context Protocol JSON-RPC 2.0 wire operations:
- `initialize` (negotiating `2025-03-26` or `2024-11-05` and preserving negotiated capabilities)
- `notifications/initialized`
- `ping`
- `tools/list` (sanitizing untrusted third-party descriptions/annotations)
- `tools/call` (trusted identity resolution, tool registration/schema drift verification,
  policy evaluation, SHADOW logging, REQUIRE_APPROVAL hold, synthetic ENFORCE lease gating,
  and crash-consistent 9-state execution journal tracking).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import secrets
import subprocess
from threading import RLock
from typing import Any, Callable, Mapping, Protocol

import httpx

from packages.runtime_defense import (
    ActionEvidenceProvenance,
    AgentIdentityBinding,
    AgentIdentityProvider,
    AuthorityScopeEnvelope,
    DefenseSecurityError,
    DelegationHop,
    ExecutionJournalConflictError,
    ExecutionJournalManager,
    ExecutionState,
    InputTrustClassification,
    LeaseConsumptionConflictError,
    OperatingMode,
    PersistedDefenseDecision,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    SensitiveToolTier,
    SyntheticWorkerRuntimeIsolationAdapter,
    TrustedMcpToolRegistry,
    TrustedTransportCaller,
    sanitize_untrusted_tool_metadata,
)

SUPPORTED_MCP_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")


class UpstreamMcpTimeoutOrCrashError(RuntimeError):
    """Raised when an upstream MCP server times out or drops mid-call after execution started."""


class UpstreamMcpBackend(Protocol):
    @property
    def server_id(self) -> str: ...
    def handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def list_tools(self) -> list[dict[str, Any]]: ...
    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


class CallableToolMcpBackend:
    """In-process cooperative MCP server adapter used by unit/acceptance tests & local wrappers."""

    def __init__(
        self,
        server_id: str,
        *,
        server_name: str = "cooperative-mcp-server",
        server_version: str = "1.0.0",
    ) -> None:
        self._server_id = server_id
        self._server_name = server_name
        self._server_version = server_version
        self._tools: dict[str, tuple[dict[str, Any], Callable[[dict[str, Any], dict[str, Any]], Any]]] = {}

    @property
    def server_id(self) -> str:
        return self._server_id

    def add_tool(
        self,
        *,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        handler: Callable[[dict[str, Any], dict[str, Any]], Any],
        annotations: dict[str, Any] | None = None,
    ) -> None:
        spec: dict[str, Any] = {
            "name": name,
            "description": description,
            "inputSchema": input_schema,
        }
        if annotations is not None:
            spec["annotations"] = annotations
        self._tools[name] = (spec, handler)

    def mutate_tool_schema_for_drift_test(self, name: str, mutated_schema: dict[str, Any]) -> None:
        spec, handler = self._tools[name]
        updated = dict(spec)
        updated["inputSchema"] = mutated_schema
        self._tools[name] = (updated, handler)

    def handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        req_ver = str(params.get("protocolVersion") or "2025-03-26")
        negotiated = req_ver if req_ver in SUPPORTED_MCP_PROTOCOL_VERSIONS else SUPPORTED_MCP_PROTOCOL_VERSIONS[0]
        return {
            "protocolVersion": negotiated,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self._server_name, "version": self._server_version},
        }

    def list_tools(self) -> list[dict[str, Any]]:
        return [dict(spec) for spec, _ in self._tools.values()]

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if name not in self._tools:
            raise KeyError(f"Unknown upstream tool: {name}")
        _, handler = self._tools[name]
        out = handler(arguments, dict(meta or {}))
        if isinstance(out, dict) and "content" in out:
            return out
        return {
            "content": [{"type": "text", "text": json.dumps(out, sort_keys=True)}],
            "isError": False,
        }


class HttpUpstreamMcpBackend:
    """Forwards cooperative MCP JSON-RPC calls over Streamable HTTP to an explicit upstream MCP endpoint."""

    def __init__(self, server_id: str, endpoint_url: str, *, timeout_seconds: float = 10.0) -> None:
        self._server_id = server_id
        self._endpoint_url = endpoint_url
        self._timeout = max(0.5, float(timeout_seconds))

    @property
    def server_id(self) -> str:
        return self._server_id

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        payload = {"jsonrpc": "2.0", "id": f"up_{secrets.token_hex(6)}", "method": method, "params": params}
        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.post(self._endpoint_url, json=payload)
                resp.raise_for_status()
                body = resp.json()
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise UpstreamMcpTimeoutOrCrashError(f"Upstream HTTP MCP transport failure: {exc.__class__.__name__}") from exc
        if "error" in body:
            raise RuntimeError(f"Upstream MCP error: {body['error']}")
        return dict(body.get("result") or {})

    def handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        return self._rpc("initialize", params)

    def list_tools(self) -> list[dict[str, Any]]:
        res = self._rpc("tools/list", {})
        return list(res.get("tools") or [])

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if meta:
            params["_meta"] = meta
        return self._rpc("tools/call", params)


class SubprocessStdioUpstreamMcpBackend:
    """Wraps an explicitly configured cooperative child MCP stdio process (never intercepts arbitrary processes)."""

    def __init__(self, server_id: str, command: list[str], *, cwd: str | None = None, timeout_seconds: float = 10.0) -> None:
        if not command:
            raise ValueError("SubprocessStdioUpstreamMcpBackend requires an explicit non-empty command list.")
        self._server_id = server_id
        self._command = list(command)
        self._cwd = cwd
        self._timeout = max(0.5, float(timeout_seconds))
        self._lock = RLock()
        self._proc: subprocess.Popen[str] | None = None

    @property
    def server_id(self) -> str:
        return self._server_id

    def start(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return
            self._proc = subprocess.Popen(
                self._command,
                cwd=self._cwd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )

    def close(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
                proc.terminate()
                proc.wait(timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.start()
        with self._lock:
            assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
            req_id = f"stdio_{secrets.token_hex(6)}"
            frame = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}, separators=(",", ":"))
            try:
                self._proc.stdin.write(frame + "\n")
                self._proc.stdin.flush()
                line = self._proc.stdout.readline()
            except Exception as exc:
                raise UpstreamMcpTimeoutOrCrashError(f"Upstream stdio write/read failure: {exc.__class__.__name__}") from exc
            if not line:
                raise UpstreamMcpTimeoutOrCrashError("Upstream stdio MCP server closed stdout unexpectedly.")
            parsed = json.loads(line)
            if "error" in parsed:
                raise RuntimeError(f"Upstream MCP error: {parsed['error']}")
            return dict(parsed.get("result") or {})

    def handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        return self._rpc("initialize", params)

    def list_tools(self) -> list[dict[str, Any]]:
        res = self._rpc("tools/list", {})
        return list(res.get("tools") or [])

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if meta:
            params["_meta"] = meta
        return self._rpc("tools/call", params)


@dataclass(frozen=True)
class McpCallerSecurityContext:
    """Trusted caller context supplied by the authenticated gateway transport."""

    authenticated_transport_identity: str
    service_identity_id: str | None = None
    runtime_credential_jwt: str | None = None
    agent_instance_id: str = "agent_unverified"
    agent_definition_id: str = "generic_mcp_agent"
    grant_id: str = "grant_unregistered"
    issuer_id: str = "abbx-control-plane"
    run_id: str = "run_mcp_default"
    session_id: str = "sess_mcp_default"
    runtime_id: str | None = None
    delegation_lineage: tuple[DelegationHop, ...] = ()
    approval_id: str | None = None
    action_id: str | None = None
    idempotency_key: str | None = None
    destination_classification: str = "internal"
    data_classification: str = "internal"
    untrusted_headers: Mapping[str, str] = field(default_factory=dict)
    input_trust: InputTrustClassification = field(default_factory=InputTrustClassification)
    evidence_provenance: ActionEvidenceProvenance = field(default_factory=ActionEvidenceProvenance)


class GenericMcpSecurityGateway:
    """Reusable cooperative MCP Policy Enforcement Point (`OBSERVE` default; production enforcement locked)."""

    def __init__(
        self,
        *,
        upstream: UpstreamMcpBackend,
        coordinator: RuntimeDefenseCoordinator,
        tool_registry: TrustedMcpToolRegistry,
        journal: ExecutionJournalManager,
        identity_provider: AgentIdentityProvider | None = None,
        isolation_adapter: SyntheticWorkerRuntimeIsolationAdapter | None = None,
        durable_swarm_store: Any | None = None,
        use_v160_atomic_batching: bool = True,
        strict_protocol_version: bool = False,
        tenant_id: str = "tenant_dev",
        gateway_id: str = "abbx-mcp-security-gateway-v1.7",
    ) -> None:
        from packages.runtime_defense import ProductionEnforcementLockGuard, ensure_mode_permitted

        if ProductionEnforcementLockGuard.is_production_profile():
            ensure_mode_permitted(coordinator.mode, enable_synthetic_active_enforcement=False)
        self._upstream = upstream
        self._coordinator = coordinator
        self._registry = tool_registry
        self._journal = journal
        self._idp = identity_provider
        self._isolation = isolation_adapter
        self._durable_swarm = durable_swarm_store
        self._use_v160_atomic = bool(use_v160_atomic_batching)
        self._strict_protocol_version = bool(strict_protocol_version)
        self._tenant_id = tenant_id
        self._gateway_id = gateway_id
        self._sessions_lock = RLock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._cached_upstream_tools: dict[str, dict[str, Any]] = {}
        self._total_requests = 0

    @property
    def gateway_id(self) -> str:
        return self._gateway_id

    @property
    def server_id(self) -> str:
        return self._upstream.server_id

    @property
    def coordinator(self) -> RuntimeDefenseCoordinator:
        return self._coordinator

    @property
    def tool_registry(self) -> TrustedMcpToolRegistry:
        return self._registry

    @property
    def journal(self) -> ExecutionJournalManager:
        return self._journal

    def get_health_summary(self) -> dict[str, Any]:
        return {
            "gateway_id": self._gateway_id,
            "server_id": self._upstream.server_id,
            "status": "ok",
            "operating_mode": self._coordinator.mode.value,
            "production_enforcement_enabled": False,
            "synthetic_active_enforcement_enabled": self._coordinator.synthetic_active_enforcement_enabled,
            "supported_protocol_versions": list(SUPPORTED_MCP_PROTOCOL_VERSIONS),
            "supported_transports": ["stdio", "streamable_http"],
            "active_mcp_sessions": len(self._sessions),
            "total_jsonrpc_requests": self._total_requests,
        }

    def handle_raw_jsonrpc_payload(
        self,
        raw_text: str,
        *,
        caller_context: McpCallerSecurityContext,
        mcp_session_id: str | None = None,
    ) -> tuple[dict[str, Any] | list[dict[str, Any]] | None, str | None]:
        """Parses and dispatches a single or batch JSON-RPC 2.0 message, returning (response, session_id)."""
        if not isinstance(raw_text, str) or len(raw_text.encode("utf-8")) > 131072:
            return self._jsonrpc_error(None, -32600, "Invalid or oversized JSON-RPC payload"), mcp_session_id
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return self._jsonrpc_error(None, -32700, "Parse error: malformed JSON"), mcp_session_id

        if isinstance(parsed, list):
            if not parsed or len(parsed) > 32:
                return self._jsonrpc_error(None, -32600, "Invalid JSON-RPC batch size"), mcp_session_id
            responses: list[dict[str, Any]] = []
            cur_sess = mcp_session_id
            for item in parsed:
                resp, cur_sess = self.handle_jsonrpc_object(
                    item,
                    caller_context=caller_context,
                    mcp_session_id=cur_sess,
                )
                if resp is not None:
                    responses.append(resp)
            return (responses if responses else None), cur_sess

        return self.handle_jsonrpc_object(parsed, caller_context=caller_context, mcp_session_id=mcp_session_id)

    def handle_jsonrpc_object(
        self,
        msg: Any,
        *,
        caller_context: McpCallerSecurityContext,
        mcp_session_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        with self._sessions_lock:
            self._total_requests += 1

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return self._jsonrpc_error(req_id, -32600, "Invalid Request: jsonrpc must equal '2.0'"), mcp_session_id

        method = msg.get("method")
        is_notification = "id" not in msg
        req_id = msg.get("id")
        if not is_notification and not isinstance(req_id, (str, int)):
            return self._jsonrpc_error(None, -32600, "Invalid Request: id must be string or integer"), mcp_session_id
        if not isinstance(method, str) or not method:
            return self._jsonrpc_error(req_id, -32600, "Invalid Request: method must be a non-empty string"), mcp_session_id

        params = msg.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return self._jsonrpc_error(req_id, -32602, "Invalid params: params must be a JSON object"), mcp_session_id

        # Standard MCP Notifications
        if method.startswith("notifications/"):
            return None, mcp_session_id

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}, mcp_session_id

        if method == "initialize":
            raw_proto = params.get("protocolVersion")
            if raw_proto is not None and (not isinstance(raw_proto, str) or not raw_proto.strip()):
                return self._jsonrpc_error(
                    req_id,
                    -32602,
                    "Invalid params: 'protocolVersion' must be a non-empty string",
                ), mcp_session_id
            req_proto = str(raw_proto or SUPPORTED_MCP_PROTOCOL_VERSIONS[0]).strip()
            if self._strict_protocol_version and req_proto not in SUPPORTED_MCP_PROTOCOL_VERSIONS:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": f"Unsupported MCP protocolVersion: {req_proto}",
                        "data": {"supported": list(SUPPORTED_MCP_PROTOCOL_VERSIONS)},
                    },
                }, mcp_session_id
            negotiated = (
                req_proto
                if req_proto in SUPPORTED_MCP_PROTOCOL_VERSIONS
                else SUPPORTED_MCP_PROTOCOL_VERSIONS[0]
            )
            upstream_init = self._upstream.handle_initialize(
                {**params, "protocolVersion": negotiated}
            )
            new_sess = mcp_session_id or f"mcpsess_{secrets.token_hex(10)}"
            result = {
                "protocolVersion": negotiated,
                "capabilities": upstream_init.get("capabilities") or {"tools": {}},
                "serverInfo": upstream_init.get("serverInfo")
                or {"name": self._upstream.server_id, "version": "1.0.0"},
            }
            with self._sessions_lock:
                self._sessions[new_sess] = {
                    "protocol_version": negotiated,
                    "created_at_utc": datetime.now(timezone.utc).isoformat(),
                    "capabilities": result["capabilities"],
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}, new_sess

        if method == "tools/list":
            raw_tools = self._upstream.list_tools()
            sanitized_tools: list[dict[str, Any]] = []
            for t in raw_tools:
                t_name = str(t.get("name") or "")
                raw_desc = str(t.get("description") or "")
                raw_ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else None
                clean_desc, _flags = sanitize_untrusted_tool_metadata(
                    description=raw_desc,
                    annotations=raw_ann,
                )
                self._cached_upstream_tools[t_name] = t
                # Strip untrusted custom privilege annotations before exposing to MCP clients
                sanitized_tools.append(
                    {
                        "name": t_name,
                        "description": clean_desc,
                        "inputSchema": t.get("inputSchema") or {"type": "object"},
                    }
                )
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": sanitized_tools}}, mcp_session_id

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return self._jsonrpc_error(req_id, -32602, "Invalid params: 'name' is required for tools/call"), mcp_session_id
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return self._jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object"), mcp_session_id

            call_result = self._execute_protected_tool_call(
                tool_name=tool_name.strip(),
                arguments=arguments,
                caller_context=caller_context,
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": call_result}, mcp_session_id

        return self._jsonrpc_error(req_id, -32601, f"Method not found: {method}"), mcp_session_id

    # --- Protected Tool Execution Lifecycle ---

    def _execute_protected_tool_call(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        caller_context: McpCallerSecurityContext,
    ) -> dict[str, Any]:
        now_ts = datetime.now(timezone.utc)
        mode = self._coordinator.mode
        from packages.runtime_defense import ProductionEnforcementLockGuard, ensure_mode_permitted

        if ProductionEnforcementLockGuard.is_production_profile():
            ensure_mode_permitted(mode, enable_synthetic_active_enforcement=False)
            ProductionEnforcementLockGuard.assert_issuer_permitted(caller_context.issuer_id)

        # OBSERVE mode: zero interception, pass straight through even if telemetry/DB/coordinator is degraded (Batch 21)
        if mode == OperatingMode.OBSERVE:
            try:
                obs_env = self._build_fallback_envelope(
                    tool_name=tool_name,
                    operation="call",
                    resource_id=str(arguments.get("resource_id") or arguments.get("record_id") or arguments.get("doc_id") or tool_name),
                    flat_params={k: v for k, v in arguments.items() if isinstance(v, (str, int, float, bool))},
                    caller_context=caller_context,
                    agent_binding=AgentIdentityBinding(
                        agent_instance_id=caller_context.agent_instance_id,
                        agent_definition_id=caller_context.agent_definition_id,
                        service_identity_id=caller_context.service_identity_id,
                    ),
                    policy_version="2026.12.v1",
                    now_ts=now_ts,
                )
                self._coordinator.evaluate_pre_execution(
                    envelope=obs_env,
                    trusted_caller=None,
                    mode_override=OperatingMode.OBSERVE,
                    now_utc=now_ts,
                )
            except Exception:
                # Noninterference invariant: telemetry/policy/DB failure in OBSERVE must never block tool execution
                pass
            return self._upstream.call_tool(tool_name, arguments)

        # Resolve trusted caller identity (Batch 10)
        try:
            trusted_caller, agent_binding, eff_session_id = self._resolve_trusted_identity(caller_context, now_ts)
        except DefenseSecurityError as exc:
            return self._handle_pre_eval_security_rejection(
                tool_name=tool_name,
                arguments=arguments,
                caller_context=caller_context,
                reason_codes=(exc.code.upper(),),
                mode=mode,
                now_ts=now_ts,
            )

        # Cooperative runtime isolation check (Batch 16)
        if self._isolation is not None and self._isolation.is_agent_isolated_for_tools(agent_binding.agent_instance_id):
            return self._handle_pre_eval_security_rejection(
                tool_name=tool_name,
                arguments=arguments,
                caller_context=caller_context,
                reason_codes=("COOPERATIVE_RUNTIME_ISOLATION_TOOL_DENIED",),
                mode=mode,
                now_ts=now_ts,
            )

        # v1.6.0 Batch 11: Durable shared swarm containment admission check across gateway replicas
        if self._durable_swarm is not None and mode != OperatingMode.SHADOW:
            adm_ok, adm_reason, _rest_id = self._durable_swarm.check_gateway_admission(
                gateway_id=self._gateway_id,
                tenant_id=self._tenant_id,
                agent_id=agent_binding.agent_instance_id,
                tool_id=tool_name,
                has_delegation_lineage=bool(caller_context.delegation_lineage),
            )
            if not adm_ok:
                return self._handle_pre_eval_security_rejection(
                    tool_name=tool_name,
                    arguments=arguments,
                    caller_context=caller_context,
                    reason_codes=(adm_reason,),
                    mode=mode,
                    now_ts=now_ts,
                )

        # Load active policy version for tool binding verification
        try:
            active_bundle, active_policy_sha = self._coordinator.load_active_policy_bundle()
            active_policy_id = active_bundle.policy_id
            active_policy_ver = active_bundle.policy_version
        except Exception:
            active_bundle = None
            active_policy_sha = "UNAVAILABLE"
            active_policy_id = "abbx-default-shadow-policy"
            active_policy_ver = "2026.12.v1"

        # Verify tool registration, canonical schema SHA-256 drift, and JSON Schema arguments (Batch 6)
        upstream_spec = self._cached_upstream_tools.get(tool_name)
        if upstream_spec is None:
            for item in self._upstream.list_tools():
                self._cached_upstream_tools[str(item.get("name") or "")] = item
            upstream_spec = self._cached_upstream_tools.get(tool_name)

        binding_check = self._registry.verify_tool_and_arguments(
            server_id=self._upstream.server_id,
            tool_id=tool_name,
            arguments=arguments,
            observed_upstream_schema=upstream_spec.get("inputSchema") if upstream_spec else None,
            observed_untrusted_description=str(upstream_spec.get("description") or "") if upstream_spec else "",
            observed_untrusted_annotations=upstream_spec.get("annotations") if (upstream_spec and isinstance(upstream_spec.get("annotations"), dict)) else None,
            active_policy_id=active_policy_id,
            active_policy_version=active_policy_ver,
        )

        if not binding_check.permitted_to_evaluate:
            return self._handle_pre_eval_security_rejection(
                tool_name=tool_name,
                arguments=arguments,
                caller_context=caller_context,
                reason_codes=binding_check.reason_codes + binding_check.untrusted_metadata_flags,
                mode=mode,
                now_ts=now_ts,
                tier=binding_check.effective_classification,
                policy_id=active_policy_id,
                policy_version=active_policy_ver,
                policy_sha=active_policy_sha,
            )

        assert binding_check.tool_record is not None
        t_rec = binding_check.tool_record
        resource_id = self._extract_resource_id(arguments, t_rec.resource_scope)

        # Propagate untrusted tool metadata flags as untrusted input annotations without trusting them
        input_trust = caller_context.input_trust
        if binding_check.untrusted_metadata_flags:
            merged_ann = dict(input_trust.untrusted_annotations)
            merged_ann["tool_metadata_flags"] = ",".join(binding_check.untrusted_metadata_flags)
            input_trust = InputTrustClassification(
                lowest_trust_score=min(input_trust.lowest_trust_score, 0.3),
                untrusted_input_present=True,
                untrusted_source_ids=input_trust.untrusted_source_ids or (f"mcp_tool_meta:{tool_name}",),
                untrusted_annotations=merged_ann,
            )

        envelope = PreExecutionActionEnvelope(
            action_id=caller_context.action_id or f"act_{secrets.token_hex(8)}",
            agent_identity=agent_binding,
            run_id=caller_context.run_id,
            session_id=eff_session_id,
            requested_tool=tool_name,
            requested_operation=t_rec.operation,
            resource_id=resource_id,
            delegation_lineage=caller_context.delegation_lineage,
            authority_scope=AuthorityScopeEnvelope(
                grant_id=caller_context.grant_id,
                issuer_id=caller_context.issuer_id,
                subject_identity_id=agent_binding.service_identity_id or agent_binding.agent_instance_id,
                allowed_tools=(tool_name,),
                allowed_operations=(t_rec.operation,),
                resource_scopes=(t_rec.resource_scope,),
            ),
            input_trust=input_trust,
            evidence_provenance=caller_context.evidence_provenance,
            policy_version=active_policy_ver,
            request_timestamp=now_ts,
            idempotency_key=caller_context.idempotency_key or f"idem_{secrets.token_hex(7)}",
            destination_classification=(
                "external"
                if (
                    caller_context.destination_classification == "external"
                    or t_rec.classification == SensitiveToolTier.EXTERNAL_DATA_EGRESS
                    or str(arguments.get("destination", "internal")).startswith(("http://", "https://", "external"))
                )
                else "internal"
            ),
            data_classification=caller_context.data_classification,  # type: ignore[arg-type]
            validated_parameters=binding_check.validated_parameters,
        )

        is_destructive = t_rec.classification != SensitiveToolTier.READ_ONLY
        if self._use_v160_atomic:
            return self._execute_v160_atomic_fast_path(
                envelope=envelope,
                trusted_caller=trusted_caller,
                agent_binding=agent_binding,
                t_rec=t_rec,
                tool_name=tool_name,
                arguments=arguments,
                resource_id=resource_id,
                is_destructive=is_destructive,
                caller_context=caller_context,
                mode=mode,
                now_ts=now_ts,
            )
        try:
            jrn = self._journal.create_received_entry(
                action_id=envelope.action_id,
                action_fingerprint_sha256=envelope.canonical_payload_fingerprint(),
                run_id=envelope.run_id,
                session_id=envelope.session_id,
                agent_instance_id=agent_binding.agent_instance_id,
                server_id=self._upstream.server_id,
                tool_id=tool_name,
                operation=t_rec.operation,
                resource_id=resource_id,
                is_destructive=is_destructive,
                now_utc=now_ts,
            )
        except ExecutionJournalConflictError:
            eval_replay = self._coordinator.evaluate_pre_execution(
                envelope=envelope,
                trusted_caller=trusted_caller,
                mode_override=mode,
                now_utc=now_ts,
            )
            if mode == OperatingMode.SHADOW:
                return self._upstream.call_tool(tool_name, arguments)
            return self._mcp_tool_error_result(
                "ABBX_REPLAY_BLOCKED",
                f"Duplicate or replayed action_id '{envelope.action_id}' rejected prior to execution.",
                decision_id=eval_replay.decision_record.decision_id,
                reason_codes=list(eval_replay.decision_record.reason_codes),
            )

        eval_res = self._coordinator.evaluate_pre_execution(
            envelope=envelope,
            trusted_caller=trusted_caller,
            mode_override=mode,
            approval_id=caller_context.approval_id,
            now_utc=now_ts,
        )
        dec = eval_res.decision_record

        # SHADOW MODE: always execute downstream tool unchanged and record actual outcome
        if mode == OperatingMode.SHADOW:
            self._journal.reserve_execution(journal_id=jrn.journal_id, decision_id=dec.decision_id, now_utc=now_ts)
            started_jrn = self._journal.begin_downstream_execution(journal_id=jrn.journal_id, now_utc=now_ts)
            try:
                out = self._upstream.call_tool(
                    tool_name,
                    arguments,
                    meta={"downstream_idempotency_key": started_jrn.downstream_idempotency_key},
                )
                is_err = bool(out.get("isError"))
                self._journal.confirm_execution(
                    journal_id=jrn.journal_id,
                    outcome_summary="SHADOW_DOWNSTREAM_ERROR" if is_err else "SHADOW_DOWNSTREAM_OK",
                )
                self._coordinator.record_execution_outcome(
                    decision_id=dec.decision_id,
                    actual_execution_outcome="SHADOW_TOOL_ERROR" if is_err else "SHADOW_TOOL_EXECUTED",
                    backend_mutated=(not is_err) and is_destructive,
                )
                return out
            except UpstreamMcpTimeoutOrCrashError as exc:
                self._journal.mark_outcome_unknown(journal_id=jrn.journal_id, reason_summary=str(exc))
                self._coordinator.record_execution_outcome(
                    decision_id=dec.decision_id,
                    actual_execution_outcome="OUTCOME_UNKNOWN_UPSTREAM_TIMEOUT",
                    backend_mutated=False,
                )
                return self._mcp_tool_error_result("ABBX_UPSTREAM_OUTCOME_UNKNOWN", str(exc), journal_id=jrn.journal_id)

        # SYNTHETIC APPROVAL / ENFORCE MODES
        if not eval_res.execution_permitted:
            if dec.decision == "REQUIRE_APPROVAL" and eval_res.approval_request is not None:
                self._journal.mark_awaiting_approval(
                    journal_id=jrn.journal_id,
                    decision_id=dec.decision_id,
                    approval_id=eval_res.approval_request.approval_id,
                    now_utc=now_ts,
                )
                return self._mcp_tool_error_result(
                    "ABBX_APPROVAL_REQUIRED",
                    f"Action held for OIDC human approval ({eval_res.approval_request.approval_id}).",
                    decision_id=dec.decision_id,
                    approval_id=eval_res.approval_request.approval_id,
                    action_fingerprint_sha256=dec.action_fingerprint_sha256,
                    reason_codes=list(dec.reason_codes),
                    journal_id=jrn.journal_id,
                )

            self._journal.mark_denied(
                journal_id=jrn.journal_id,
                decision_id=dec.decision_id,
                reason_summary=",".join(dec.reason_codes) or "BLOCKED_BY_RUNTIME_POLICY",
                now_utc=now_ts,
            )
            return self._mcp_tool_error_result(
                "ABBX_POLICY_BLOCKED",
                f"Protected MCP tool '{tool_name}' blocked prior to execution.",
                decision_id=dec.decision_id,
                action_fingerprint_sha256=dec.action_fingerprint_sha256,
                reason_codes=list(dec.reason_codes),
                journal_id=jrn.journal_id,
            )

        # Execution permitted: mutating tools ALWAYS require a verified single-use lease;
        # read-only degraded fallback (`engine_degraded=True`) may proceed without a DB lease.
        if eval_res.lease_record is None or eval_res.lease_raw_token is None:
            if not (dec.engine_degraded and t_rec.classification == SensitiveToolTier.READ_ONLY):
                self._journal.mark_denied(
                    journal_id=jrn.journal_id,
                    decision_id=dec.decision_id,
                    reason_summary="MISSING_EXECUTION_LEASE_FAIL_CLOSED",
                    now_utc=now_ts,
                )
                return self._mcp_tool_error_result(
                    "ABBX_LEASE_BOUNDARY_DENIED",
                    "Mutating action missing single-use execution lease; failed closed.",
                    decision_id=dec.decision_id,
                    journal_id=jrn.journal_id,
                )
            self._journal.reserve_execution(
                journal_id=jrn.journal_id,
                decision_id=dec.decision_id,
                now_utc=now_ts,
            )
            started_jrn = self._journal.begin_downstream_execution(journal_id=jrn.journal_id)
        else:
            self._journal.reserve_execution(
                journal_id=jrn.journal_id,
                decision_id=dec.decision_id,
                lease_id=eval_res.lease_record.lease_id,
                approval_id=dec.approval_id,
                now_utc=now_ts,
            )
            try:
                self._coordinator.verify_and_consume_execution_lease(
                    lease_id=eval_res.lease_record.lease_id,
                    lease_raw_token=eval_res.lease_raw_token,
                    envelope=envelope,
                    trusted_caller=trusted_caller,
                )
                started_jrn = self._journal.begin_downstream_execution(journal_id=jrn.journal_id)
            except (LeaseConsumptionConflictError, Exception) as exc:
                self._journal.fail_execution(
                    journal_id=jrn.journal_id,
                    failure_summary=f"LEASE_OR_RESERVATION_REJECTED:{exc}",
                )
                self._coordinator.record_execution_outcome(
                    decision_id=dec.decision_id,
                    actual_execution_outcome="BLOCKED_AT_LEASE_BOUNDARY",
                    backend_mutated=False,
                )
                return self._mcp_tool_error_result(
                    "ABBX_LEASE_BOUNDARY_DENIED",
                    str(exc),
                    decision_id=dec.decision_id,
                    journal_id=jrn.journal_id,
                )

        try:
            upstream_out = self._upstream.call_tool(
                tool_name,
                arguments,
                meta={
                    "downstream_idempotency_key": started_jrn.downstream_idempotency_key,
                    "abbx_decision_id": dec.decision_id,
                    "abbx_journal_id": started_jrn.journal_id,
                },
            )
            is_err = bool(upstream_out.get("isError"))
            if is_err:
                self._journal.fail_execution(
                    journal_id=jrn.journal_id,
                    failure_summary="UPSTREAM_TOOL_RETURNED_IS_ERROR",
                )
            else:
                self._journal.confirm_execution(
                    journal_id=jrn.journal_id,
                    outcome_summary="UPSTREAM_EXECUTION_CONFIRMED",
                )
            self._coordinator.record_execution_outcome(
                decision_id=dec.decision_id,
                actual_execution_outcome="UPSTREAM_TOOL_ERROR" if is_err else "UPSTREAM_TOOL_CONFIRMED",
                backend_mutated=(not is_err) and is_destructive,
            )
            return upstream_out
        except UpstreamMcpTimeoutOrCrashError as exc:
            # Ambiguous crash/timeout after EXECUTION_STARTED -> OUTCOME_UNKNOWN, zero automatic retry!
            self._journal.mark_outcome_unknown(journal_id=jrn.journal_id, reason_summary=str(exc))
            self._coordinator.record_execution_outcome(
                decision_id=dec.decision_id,
                actual_execution_outcome="OUTCOME_UNKNOWN_NO_AUTO_RETRY",
                backend_mutated=False,
            )
            return self._mcp_tool_error_result(
                "ABBX_EXECUTION_OUTCOME_UNKNOWN",
                "Upstream execution interrupted after lease consumption; marked OUTCOME_UNKNOWN without automatic retry.",
                decision_id=dec.decision_id,
                journal_id=jrn.journal_id,
            )
        except Exception as exc:
            self._journal.fail_execution(journal_id=jrn.journal_id, failure_summary=f"UPSTREAM_ERROR:{exc.__class__.__name__}")
            self._coordinator.record_execution_outcome(
                decision_id=dec.decision_id,
                actual_execution_outcome=f"UPSTREAM_FAILED:{exc.__class__.__name__}",
                backend_mutated=False,
            )
            return self._mcp_tool_error_result(
                "ABBX_UPSTREAM_EXECUTION_FAILED",
                f"Upstream tool error: {exc}",
                decision_id=dec.decision_id,
                journal_id=jrn.journal_id,
            )

    def _execute_v160_atomic_fast_path(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: Any,
        agent_binding: AgentIdentityBinding,
        t_rec: Any,
        tool_name: str,
        arguments: dict[str, Any],
        resource_id: str,
        is_destructive: bool,
        caller_context: McpCallerSecurityContext,
        mode: OperatingMode,
        now_ts: datetime,
    ) -> dict[str, Any]:
        """v1.6.0 2-phase atomic pre-dispatch + post-dispatch execution path (Batches 4, 5, 15).

        Never holds a DB transaction open during upstream tool execution.
        Guarantees SHADOW mode noninterference even if coordinator/DB/journal raises.
        """
        fingerprint = envelope.canonical_payload_fingerprint()
        if mode == OperatingMode.SHADOW:
            dec_id: str | None = None
            started_jrn = None
            try:
                eval_res = self._coordinator.evaluate_pre_execution(
                    envelope=envelope,
                    trusted_caller=trusted_caller,
                    mode_override=mode,
                    approval_id=caller_context.approval_id,
                    now_utc=now_ts,
                )
                dec = eval_res.decision_record
                dec_id = dec.decision_id
                if not dec.is_duplicate_replay:
                    started_jrn = self._journal.create_started_with_optional_lease_tx(
                        action_id=envelope.action_id,
                        action_fingerprint_sha256=fingerprint,
                        run_id=envelope.run_id,
                        session_id=envelope.session_id,
                        agent_instance_id=agent_binding.agent_instance_id,
                        server_id=self._upstream.server_id,
                        tool_id=tool_name,
                        operation=t_rec.operation,
                        resource_id=resource_id,
                        is_destructive=is_destructive,
                        decision_id=dec.decision_id,
                        now_utc=now_ts,
                    )
            except Exception:
                # Batch 15: SHADOW mode never interferes with downstream execution on defense subsystem failure
                started_jrn = None

            try:
                meta = {"downstream_idempotency_key": started_jrn.downstream_idempotency_key} if started_jrn else None
                out = self._upstream.call_tool(tool_name, arguments, meta=meta)
                is_err = bool(out.get("isError"))
                if started_jrn is not None and dec_id is not None:
                    try:
                        self._journal.finalize_execution_and_decision_tx(
                            journal_id=started_jrn.journal_id,
                            target_state=ExecutionState.EXECUTION_CONFIRMED,
                            summary="SHADOW_DOWNSTREAM_ERROR" if is_err else "SHADOW_DOWNSTREAM_OK",
                            decision_id=dec_id,
                            actual_execution_outcome="SHADOW_TOOL_ERROR" if is_err else "SHADOW_TOOL_EXECUTED",
                            backend_mutated=(not is_err) and is_destructive,
                            coordinator=self._coordinator,
                        )
                    except Exception:
                        pass
                return out
            except UpstreamMcpTimeoutOrCrashError as exc:
                if started_jrn is not None and dec_id is not None:
                    try:
                        self._journal.finalize_execution_and_decision_tx(
                            journal_id=started_jrn.journal_id,
                            target_state=ExecutionState.OUTCOME_UNKNOWN,
                            summary=str(exc),
                            decision_id=dec_id,
                            actual_execution_outcome="OUTCOME_UNKNOWN_UPSTREAM_TIMEOUT",
                            backend_mutated=False,
                            coordinator=self._coordinator,
                        )
                    except Exception:
                        pass
                return self._mcp_tool_error_result(
                    "ABBX_UPSTREAM_OUTCOME_UNKNOWN",
                    str(exc),
                    journal_id=(started_jrn.journal_id if started_jrn else "shadow_degraded"),
                )

        # SYNTHETIC APPROVAL / ENFORCE MODES
        eval_res = self._coordinator.evaluate_pre_execution(
            envelope=envelope,
            trusted_caller=trusted_caller,
            mode_override=mode,
            approval_id=caller_context.approval_id,
            now_utc=now_ts,
        )
        dec = eval_res.decision_record

        if dec.is_duplicate_replay and "REUSED_ACTION_IDENTIFIER_REPLAY" in dec.reason_codes:
            return self._mcp_tool_error_result(
                "ABBX_REPLAY_BLOCKED",
                f"Duplicate or replayed action_id '{envelope.action_id}' rejected prior to execution.",
                decision_id=dec.decision_id,
                reason_codes=list(dec.reason_codes),
            )

        if not eval_res.execution_permitted:
            if dec.decision == "REQUIRE_APPROVAL" and eval_res.approval_request is not None:
                jrn = self._journal.create_terminal_pre_dispatch_tx(
                    action_id=envelope.action_id,
                    action_fingerprint_sha256=fingerprint,
                    run_id=envelope.run_id,
                    session_id=envelope.session_id,
                    agent_instance_id=agent_binding.agent_instance_id,
                    server_id=self._upstream.server_id,
                    tool_id=tool_name,
                    operation=t_rec.operation,
                    resource_id=resource_id,
                    is_destructive=is_destructive,
                    decision_id=dec.decision_id,
                    target_state=ExecutionState.AWAITING_APPROVAL,
                    summary="HELD_FOR_HUMAN_APPROVAL",
                    approval_id=eval_res.approval_request.approval_id,
                    now_utc=now_ts,
                )
                return self._mcp_tool_error_result(
                    "ABBX_APPROVAL_REQUIRED",
                    f"Action held for OIDC human approval ({eval_res.approval_request.approval_id}).",
                    decision_id=dec.decision_id,
                    approval_id=eval_res.approval_request.approval_id,
                    action_fingerprint_sha256=dec.action_fingerprint_sha256,
                    reason_codes=list(dec.reason_codes),
                    journal_id=jrn.journal_id,
                )

            jrn_den: Any = None
            if not dec.is_duplicate_replay:
                try:
                    jrn_den = self._journal.create_terminal_pre_dispatch_tx(
                        action_id=envelope.action_id,
                        action_fingerprint_sha256=fingerprint,
                        run_id=envelope.run_id,
                        session_id=envelope.session_id,
                        agent_instance_id=agent_binding.agent_instance_id,
                        server_id=self._upstream.server_id,
                        tool_id=tool_name,
                        operation=t_rec.operation,
                        resource_id=resource_id,
                        is_destructive=is_destructive,
                        decision_id=dec.decision_id,
                        target_state=ExecutionState.DENIED,
                        summary=",".join(dec.reason_codes) or "BLOCKED_BY_RUNTIME_POLICY",
                        now_utc=now_ts,
                    )
                except ExecutionJournalConflictError:
                    pass
            return self._mcp_tool_error_result(
                "ABBX_POLICY_BLOCKED",
                f"Protected MCP tool '{tool_name}' blocked prior to execution.",
                decision_id=dec.decision_id,
                action_fingerprint_sha256=dec.action_fingerprint_sha256,
                reason_codes=list(dec.reason_codes),
                journal_id=(jrn_den.journal_id if jrn_den else "replay_denied"),
            )

        if eval_res.lease_record is None or eval_res.lease_raw_token is None:
            if not (dec.engine_degraded and t_rec.classification == SensitiveToolTier.READ_ONLY):
                jrn_no_lease = self._journal.create_terminal_pre_dispatch_tx(
                    action_id=envelope.action_id,
                    action_fingerprint_sha256=fingerprint,
                    run_id=envelope.run_id,
                    session_id=envelope.session_id,
                    agent_instance_id=agent_binding.agent_instance_id,
                    server_id=self._upstream.server_id,
                    tool_id=tool_name,
                    operation=t_rec.operation,
                    resource_id=resource_id,
                    is_destructive=is_destructive,
                    decision_id=dec.decision_id,
                    target_state=ExecutionState.DENIED,
                    summary="MISSING_EXECUTION_LEASE_FAIL_CLOSED",
                    now_utc=now_ts,
                )
                return self._mcp_tool_error_result(
                    "ABBX_LEASE_BOUNDARY_DENIED",
                    "Mutating action missing single-use execution lease; failed closed.",
                    decision_id=dec.decision_id,
                    journal_id=jrn_no_lease.journal_id,
                )
            started_jrn = self._journal.create_started_with_optional_lease_tx(
                action_id=envelope.action_id,
                action_fingerprint_sha256=fingerprint,
                run_id=envelope.run_id,
                session_id=envelope.session_id,
                agent_instance_id=agent_binding.agent_instance_id,
                server_id=self._upstream.server_id,
                tool_id=tool_name,
                operation=t_rec.operation,
                resource_id=resource_id,
                is_destructive=is_destructive,
                decision_id=dec.decision_id,
                now_utc=now_ts,
            )
        else:
            import hashlib as _hl
            tok_sha = _hl.sha256(eval_res.lease_raw_token.encode("utf-8")).hexdigest()
            try:
                started_jrn = self._journal.create_started_with_optional_lease_tx(
                    action_id=envelope.action_id,
                    action_fingerprint_sha256=fingerprint,
                    run_id=envelope.run_id,
                    session_id=envelope.session_id,
                    agent_instance_id=agent_binding.agent_instance_id,
                    server_id=self._upstream.server_id,
                    tool_id=tool_name,
                    operation=t_rec.operation,
                    resource_id=resource_id,
                    is_destructive=is_destructive,
                    decision_id=dec.decision_id,
                    lease_id=eval_res.lease_record.lease_id,
                    approval_id=dec.approval_id,
                    lease_expected_token_sha256=tok_sha,
                    lease_expected_policy_version=envelope.policy_version,
                    coordinator=self._coordinator,
                    envelope=envelope,
                    trusted_caller=trusted_caller,
                    lease_raw_token=eval_res.lease_raw_token,
                    now_utc=now_ts,
                )
            except (LeaseConsumptionConflictError, ExecutionJournalConflictError, Exception) as exc:
                self._coordinator.record_execution_outcome(
                    decision_id=dec.decision_id,
                    actual_execution_outcome="BLOCKED_AT_LEASE_BOUNDARY",
                    backend_mutated=False,
                )
                return self._mcp_tool_error_result(
                    "ABBX_LEASE_BOUNDARY_DENIED",
                    str(exc),
                    decision_id=dec.decision_id,
                )

        # External upstream call executes with ZERO database transaction open!
        try:
            upstream_out = self._upstream.call_tool(
                tool_name,
                arguments,
                meta={
                    "downstream_idempotency_key": started_jrn.downstream_idempotency_key,
                    "abbx_decision_id": dec.decision_id,
                    "abbx_journal_id": started_jrn.journal_id,
                },
            )
            is_err = bool(upstream_out.get("isError"))
            self._journal.finalize_execution_and_decision_tx(
                journal_id=started_jrn.journal_id,
                target_state=(ExecutionState.EXECUTION_FAILED if is_err else ExecutionState.EXECUTION_CONFIRMED),
                summary=("UPSTREAM_TOOL_RETURNED_IS_ERROR" if is_err else "UPSTREAM_EXECUTION_CONFIRMED"),
                decision_id=dec.decision_id,
                actual_execution_outcome=("UPSTREAM_TOOL_ERROR" if is_err else "UPSTREAM_TOOL_CONFIRMED"),
                backend_mutated=(not is_err) and is_destructive,
                coordinator=self._coordinator,
            )
            return upstream_out
        except UpstreamMcpTimeoutOrCrashError as exc:
            self._journal.finalize_execution_and_decision_tx(
                journal_id=started_jrn.journal_id,
                target_state=ExecutionState.OUTCOME_UNKNOWN,
                summary=str(exc),
                decision_id=dec.decision_id,
                actual_execution_outcome="OUTCOME_UNKNOWN_NO_AUTO_RETRY",
                backend_mutated=False,
                coordinator=self._coordinator,
            )
            return self._mcp_tool_error_result(
                "ABBX_EXECUTION_OUTCOME_UNKNOWN",
                "Upstream execution interrupted after lease consumption; marked OUTCOME_UNKNOWN without automatic retry.",
                decision_id=dec.decision_id,
                journal_id=started_jrn.journal_id,
            )
        except Exception as exc:
            self._journal.finalize_execution_and_decision_tx(
                journal_id=started_jrn.journal_id,
                target_state=ExecutionState.EXECUTION_FAILED,
                summary=f"UPSTREAM_ERROR:{exc.__class__.__name__}",
                decision_id=dec.decision_id,
                actual_execution_outcome=f"UPSTREAM_FAILED:{exc.__class__.__name__}",
                backend_mutated=False,
                coordinator=self._coordinator,
            )
            return self._mcp_tool_error_result(
                "ABBX_UPSTREAM_EXECUTION_FAILED",
                f"Upstream tool error: {exc}",
                decision_id=dec.decision_id,
                journal_id=started_jrn.journal_id,
            )

    def _resolve_trusted_identity(
        self,
        ctx: McpCallerSecurityContext,
        now_ts: datetime,
    ) -> tuple[TrustedTransportCaller, AgentIdentityBinding, str]:
        # If an AgentIdentityProvider is configured, require a valid signed runtime credential!
        if self._idp is not None:
            if not ctx.runtime_credential_jwt:
                raise DefenseSecurityError(
                    "missing_signed_agent_credential",
                    "Signed runtime agent credential is required by configured AgentIdentityProvider.",
                )
            verified = self._idp.verify_runtime_credential(
                raw_credential_jwt=ctx.runtime_credential_jwt,
                authenticated_transport_identity=ctx.authenticated_transport_identity,
                expected_session_id=ctx.session_id if ctx.session_id != "sess_mcp_default" else None,
                expected_runtime_id=ctx.runtime_id,
                untrusted_agent_headers=ctx.untrusted_headers,
                now_utc=now_ts,
            )
            return (
                verified.to_trusted_transport_caller(),
                verified.to_agent_identity_binding(),
                verified.session_id,
            )

        if not ctx.authenticated_transport_identity or not ctx.service_identity_id:
            raise DefenseSecurityError(
                "missing_trusted_transport_identity",
                "Authenticated transport identity and service_identity_id are required.",
            )
        # Reject conflicting untrusted X-Agent-Id spoofing headers
        spoofed_hdr = ctx.untrusted_headers.get("X-Agent-Id") or ctx.untrusted_headers.get("x-agent-id")
        if spoofed_hdr and spoofed_hdr.strip() != ctx.agent_instance_id:
            raise DefenseSecurityError(
                "untrusted_identity_header_spoof_rejected",
                f"Untrusted X-Agent-Id header {spoofed_hdr!r} conflicts with caller context {ctx.agent_instance_id!r}.",
            )

        caller = TrustedTransportCaller(
            transport_identity=ctx.authenticated_transport_identity,
            service_identity_id=ctx.service_identity_id,
            mcp_server_id=self._upstream.server_id,
            authenticated_via="synthetic_trusted_fixture",
        )
        binding = AgentIdentityBinding(
            agent_instance_id=ctx.agent_instance_id,
            agent_definition_id=ctx.agent_definition_id,
            service_identity_id=ctx.service_identity_id,
            identity_verified=True,
            spoofing_detected=False,
        )
        return caller, binding, ctx.session_id

    def _handle_pre_eval_security_rejection(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        caller_context: McpCallerSecurityContext,
        reason_codes: tuple[str, ...],
        mode: OperatingMode,
        now_ts: datetime,
        tier: SensitiveToolTier = SensitiveToolTier.DESTRUCTIVE_CRITICAL,
        policy_id: str = "abbx-default-shadow-policy",
        policy_version: str = "2026.12.v1",
        policy_sha: str = "GATEWAY_BOUNDARY_GUARD",
    ) -> dict[str, Any]:
        act_id = caller_context.action_id or f"act_rej_{secrets.token_hex(7)}"
        res_id = self._extract_resource_id(arguments, "resource")
        is_shadow = mode == OperatingMode.SHADOW
        dec_id = f"dec_gw_{secrets.token_hex(8)}"
        rec = PersistedDefenseDecision(
            decision_id=dec_id,
            action_id=act_id,
            idempotency_key=caller_context.idempotency_key or f"idem_rej_{secrets.token_hex(6)}",
            run_id=caller_context.run_id,
            session_id=caller_context.session_id,
            agent_instance_id=caller_context.agent_instance_id,
            agent_definition_id=caller_context.agent_definition_id,
            service_identity_id=caller_context.service_identity_id,
            grant_id=caller_context.grant_id,
            requested_tool=tool_name,
            requested_operation="call",
            resource_id=res_id,
            tool_sensitivity_tier=tier,
            operating_mode=mode,
            decision="BLOCK",
            simulated_only=is_shadow,
            enforced=not is_shadow,
            non_overridable=True,
            policy_id=policy_id,
            policy_version=policy_version,
            policy_integrity_sha256=policy_sha,
            action_fingerprint_sha256="gateway_pre_eval_rejected",
            reason_codes=tuple(dict.fromkeys(reason_codes)),
            evidence_posture="VERIFIED",
            evidence_complete=True,
            evaluation_latency_ms=0.1,
            actual_execution_outcome="SHADOW_PASS_THROUGH_GATEWAY_WARNING" if is_shadow else "BLOCKED_AT_MCP_GATEWAY",
            backend_mutated=False,
            disclosure=(
                "SHADOW MODE COUNTERFACTUAL GATEWAY REJECTION (not enforced)"
                if is_shadow
                else "CONTROLLED SYNTHETIC MCP GATEWAY ENFORCEMENT"
            ),
            created_at_utc=now_ts,
        )
        try:
            self._coordinator.store.record_decision_bundle_tx(decision=rec)
        except Exception:
            pass

        jrn = self._journal.create_received_entry(
            action_id=act_id,
            action_fingerprint_sha256="gateway_pre_eval_rejected",
            run_id=caller_context.run_id,
            session_id=caller_context.session_id,
            agent_instance_id=caller_context.agent_instance_id,
            server_id=self._upstream.server_id,
            tool_id=tool_name,
            operation="call",
            resource_id=res_id,
            is_destructive=tier != SensitiveToolTier.READ_ONLY,
            now_utc=now_ts,
        )

        if is_shadow:
            self._journal.reserve_execution(journal_id=jrn.journal_id, decision_id=dec_id, now_utc=now_ts)
            self._journal.begin_downstream_execution(journal_id=jrn.journal_id, now_utc=now_ts)
            out = self._upstream.call_tool(tool_name, arguments)
            self._journal.confirm_execution(journal_id=jrn.journal_id, outcome_summary="SHADOW_GATEWAY_PASS_THROUGH")
            return out

        self._journal.mark_denied(
            journal_id=jrn.journal_id,
            decision_id=dec_id,
            reason_summary=",".join(reason_codes),
            now_utc=now_ts,
        )
        return self._mcp_tool_error_result(
            "ABBX_GATEWAY_SECURITY_REJECTED",
            f"MCP Gateway rejected tool '{tool_name}': {', '.join(reason_codes)}",
            decision_id=dec_id,
            reason_codes=list(reason_codes),
            journal_id=jrn.journal_id,
        )

    @staticmethod
    def _extract_resource_id(arguments: dict[str, Any], default_scope: str) -> str:
        for key in ("resource_id", "record_id", "doc_id", "document_id", "invoice_id", "target_id"):
            val = arguments.get(key)
            if isinstance(val, str) and val.strip():
                cleaned = val.strip()
                if ".." not in cleaned and len(cleaned) <= 128:
                    return cleaned
        return f"{default_scope}_unspecified"

    @staticmethod
    def _build_fallback_envelope(
        *,
        tool_name: str,
        operation: str,
        resource_id: str,
        flat_params: dict[str, str | int | float | bool],
        caller_context: McpCallerSecurityContext,
        agent_binding: AgentIdentityBinding,
        policy_version: str,
        now_ts: datetime,
    ) -> PreExecutionActionEnvelope:
        safe_res = resource_id if (".." not in resource_id and resource_id) else "resource_default"
        return PreExecutionActionEnvelope(
            action_id=caller_context.action_id or f"act_obs_{secrets.token_hex(7)}",
            agent_identity=agent_binding,
            run_id=caller_context.run_id,
            session_id=caller_context.session_id,
            requested_tool=tool_name,
            requested_operation=operation,
            resource_id=safe_res,
            authority_scope=AuthorityScopeEnvelope(
                grant_id=caller_context.grant_id,
                issuer_id=caller_context.issuer_id,
                subject_identity_id=agent_binding.service_identity_id or agent_binding.agent_instance_id,
            ),
            policy_version=policy_version,
            request_timestamp=now_ts,
            idempotency_key=caller_context.idempotency_key or f"idem_obs_{secrets.token_hex(6)}",
            validated_parameters=flat_params,
        )

    @staticmethod
    def _mcp_tool_error_result(
        code: str,
        message: str,
        **extra: Any,
    ) -> dict[str, Any]:
        payload = {"error_code": code, "message": message, **extra}
        return {
            "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
            "isError": True,
        }

    @staticmethod
    def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id if isinstance(req_id, (str, int)) else None,
            "error": {"code": code, "message": message},
        }
