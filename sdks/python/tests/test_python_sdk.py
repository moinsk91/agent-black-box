# Licensed under the Apache License, Version 2.0 (the "License");
# Unit & live FastAPI gateway integration tests for `abbx-runtime-defense` Python SDK (Batch 7 & Batch 9).

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SDK_SRC = REPO_ROOT / "sdks" / "python" / "src"
GW_SRC = REPO_ROOT / "services" / "mcp-security-gateway" / "src"
for p in (REPO_ROOT, SDK_SRC, GW_SRC):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from abbx_runtime_defense import (  # noqa: E402
    AbbxDefenseError,
    ApprovalRequiredError,
    AsyncRuntimeDefenseClient,
    ContractValidationError,
    PolicyBlockedError,
    ProtectedMcpToolAdapter,
    RuntimeDefenseClient,
    SdkDefenseConfig,
    build_action_envelope,
    compute_action_fingerprint_sha256,
    compute_schema_sha256,
    validate_contract_payload,
)
from mcp_security_gateway import (  # noqa: E402
    CallableToolMcpBackend,
    GenericMcpSecurityGateway,
    create_mcp_gateway_http_app,
)
from packages.runtime_defense import (  # noqa: E402
    AdminPrincipal,
    AuthorityGrantStatus,
    ExecutionJournalManager,
    ExecutionState,
    OperatingMode,
    PreExecutionActionEnvelope,
    RuntimeDefenseCoordinator,
    TrustedAuthorityGrant,
    TrustedMcpToolRegistry,
)


def _build_test_gateway() -> tuple[GenericMcpSecurityGateway, object, str]:
    now = datetime.now(timezone.utc)
    svc_tok = "_".join(["svc", "py", "sdk", "01"])
    coord = RuntimeDefenseCoordinator(
        mode=OperatingMode.SHADOW,
        enable_synthetic_active_enforcement=True,
        allowed_transport_callers=frozenset({"mcp-sdk-gateway-client", "synthetic-test-harness"}),
    )
    admin = AdminPrincipal(principal_id="sec-admin-1", role="policy_admin")
    coord.register_authority_grant(
        TrustedAuthorityGrant(
            grant_id="grant_doc_reader",
            issuer_id="abbx-control-plane",
            subject_identity_id="doc-service",
            capabilities=("docs.read",),
            allowed_tools=("read_document",),
            allowed_operations=("read",),
            resource_scopes=("doc",),
            allowed_destinations=("internal",),
            status=AuthorityGrantStatus.ACTIVE,
            issued_at_utc=now - timedelta(hours=1),
            expires_at_utc=now + timedelta(days=7),
        ),
        admin=admin,
    )
    upstream = CallableToolMcpBackend("mcp_py_sdk_srv")
    reg = TrustedMcpToolRegistry()
    reg.register_server(
        server_id="mcp_py_sdk_srv",
        display_name="Python SDK Test MCP",
        transport="streamable_http",
        admin=admin,
    )
    from packages.runtime_defense import SensitiveToolTier

    reg.register_tool(
        server_id="mcp_py_sdk_srv",
        tool_id="read_document",
        input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
        operation="read",
        resource_scope="doc",
        classification=SensitiveToolTier.READ_ONLY,
        required_capabilities=("docs.read",),
        policy_id="abbx-default-shadow-policy",
        admin=admin,
    )
    reg.register_tool(
        server_id="mcp_py_sdk_srv",
        tool_id="delete_document",
        input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
        operation="delete",
        resource_scope="doc",
        classification=SensitiveToolTier.DESTRUCTIVE_CRITICAL,
        required_capabilities=("docs.delete",),
        policy_id="abbx-default-shadow-policy",
        admin=admin,
    )
    jrn = ExecutionJournalManager()
    gw = GenericMcpSecurityGateway(
        upstream=upstream,
        coordinator=coord,
        tool_registry=reg,
        journal=jrn,
    )
    app = create_mcp_gateway_http_app(gw, expected_service_token=svc_tok)
    return gw, app, svc_tok


def test_python_sdk_contracts_and_fingerprint_match_core_model() -> None:
    golden = json.loads(
        (REPO_ROOT / "contracts" / "runtime-defense" / "v1.3" / "golden_fixtures.json").read_text(encoding="utf-8")
    )
    env_dict = dict(golden["golden_vectors"]["action_envelope"])
    sdk_fp = compute_action_fingerprint_sha256(env_dict)
    core_env = PreExecutionActionEnvelope.model_validate(
        {k: v for k, v in env_dict.items() if k != "contract_version"}
    )
    assert sdk_fp == core_env.canonical_payload_fingerprint()

    validate_contract_payload("action_envelope", env_dict)
    tool_reg = dict(golden["golden_vectors"]["tool_registration"])
    tool_reg["schema_sha256"] = compute_schema_sha256(tool_reg["input_schema"])
    validate_contract_payload("tool_registration", tool_reg)

    for neg in golden["negative_cases"]:
        with pytest.raises(ContractValidationError) as exc:
            validate_contract_payload(neg["contract_type"], neg["payload"])
        assert exc.value.code == neg["expected_error"]


def test_python_sdk_rejects_plaintext_remote_http() -> None:
    cfg = SdkDefenseConfig(
        gateway_url="http://remote-defense.example.org:8550",
        service_token="_".join(["svc", "tok"]),
        server_id="mcp_srv",
        service_identity_id="doc-service",
    )
    with pytest.raises(AbbxDefenseError) as exc:
        RuntimeDefenseClient(cfg)
    assert exc.value.code == "INSECURE_REMOTE_HTTP_REJECTED"


def test_python_sdk_sync_and_async_gateway_protection() -> None:
    gw, app, svc_tok = _build_test_gateway()
    transport = httpx.WSGITransport if hasattr(httpx, "WSGITransport") else None  # unused; ASGITransport below
    _ = transport
    from fastapi.testclient import TestClient

    tc = TestClient(app)

    class _TestClientTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            r = tc.request(
                request.method,
                str(request.url.raw_path.decode("ascii")),
                content=request.content,
                headers=dict(request.headers),
            )
            return httpx.Response(status_code=r.status_code, headers=dict(r.headers), content=r.content)

    cfg = SdkDefenseConfig(
        gateway_url="http://127.0.0.1:8550",
        service_token=svc_tok,
        server_id="mcp_py_sdk_srv",
        service_identity_id="doc-service",
        default_mode="ENFORCE",
    )
    backend_docs = {"doc_100": "CONFIDENTIAL_RECORD"}

    with RuntimeDefenseClient(cfg, http_transport=_TestClientTransport()) as client:
        adapter = ProtectedMcpToolAdapter(client)

        @adapter.register_and_wrap(
            tool_id="read_document",
            operation="read",
            resource_scope="doc",
            classification="READ_ONLY",
            required_capabilities=["docs.read"],
            input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
        )
        def read_doc(args: dict[str, str], *, downstream_idempotency_key: str) -> dict[str, str]:
            return {"body": backend_docs[args["doc_id"]], "ds_key": downstream_idempotency_key}

        @adapter.register_and_wrap(
            tool_id="delete_document",
            operation="delete",
            resource_scope="doc",
            classification="DESTRUCTIVE_CRITICAL",
            required_capabilities=["docs.delete"],
            input_schema={"type": "object", "required": ["doc_id"], "properties": {"doc_id": {"type": "string"}}},
        )
        def delete_doc(args: dict[str, str], *, downstream_idempotency_key: str) -> dict[str, str]:
            del backend_docs[args["doc_id"]]
            return {"deleted": args["doc_id"], "ds_key": downstream_idempotency_key}

        # 1. Authorized read succeeds & confirms journal
        res = read_doc(
            {"doc_id": "doc_100"},
            agent_instance_id="agent_reader_1",
            agent_definition_id="reader_agent",
            grant_id="grant_doc_reader",
            run_id="run_sdk_1",
            session_id="sess_sdk_1",
        )
        assert res["body"] == "CONFIDENTIAL_RECORD"
        assert res["ds_key"].startswith("abbx_ds_")

        # 2. Unauthorized destructive delete is BLOCKED pre-execution; backend state untouched!
        with pytest.raises(PolicyBlockedError):
            delete_doc(
                {"doc_id": "doc_100"},
                agent_instance_id="agent_reader_1",
                agent_definition_id="reader_agent",
                grant_id="grant_doc_reader",
                run_id="run_sdk_1",
                session_id="sess_sdk_1",
            )
        assert backend_docs["doc_100"] == "CONFIDENTIAL_RECORD"

        # 3. Ambiguous downstream TimeoutError marks journal OUTCOME_UNKNOWN without auto-retry!
        env_timeout = build_action_envelope(
            agent_instance_id="agent_reader_1",
            agent_definition_id="reader_agent",
            service_identity_id="doc-service",
            run_id="run_sdk_1",
            session_id="sess_sdk_1",
            requested_tool="read_document",
            requested_operation="read",
            resource_id="doc_100",
            grant_id="grant_doc_reader",
        )

        def _SimulatedTimeout(_ds_key: str) -> None:
            raise TimeoutError("simulated upstream socket drop")

        with pytest.raises(TimeoutError):
            client.execute_protected(envelope=env_timeout, fn=_SimulatedTimeout, is_destructive=True)
        jrn_entry = gw.journal.get_by_action_id(env_timeout["action_id"])
        assert jrn_entry is not None
        assert jrn_entry.state == ExecutionState.OUTCOME_UNKNOWN

    # 4. AsyncRuntimeDefenseClient verification
    async def _run_async() -> None:
        async with AsyncRuntimeDefenseClient(cfg, http_transport=httpx.ASGITransport(app=app)) as aclient:
            aenv = build_action_envelope(
                agent_instance_id="agent_reader_1",
                agent_definition_id="reader_agent",
                service_identity_id="doc-service",
                run_id="run_sdk_async",
                session_id="sess_sdk_async",
                requested_tool="read_document",
                requested_operation="read",
                resource_id="doc_100",
                grant_id="grant_doc_reader",
            )

            async def _async_handler(ds_key: str) -> str:
                return f"async_ok:{ds_key}"

            out = await aclient.execute_protected_async(envelope=aenv, fn=_async_handler)
            assert out.startswith("async_ok:abbx_ds_")

    asyncio.run(_run_async())
    _ = ApprovalRequiredError
