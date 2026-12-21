// Licensed under the Apache License, Version 2.0 (the "License");
// Unit & HTTP integration tests for `@abbxai/runtime-defense` (Batch 8 & Batch 9).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AbbxDefenseError,
  ApprovalRequiredError,
  CONTRACT_VERSION,
  ContractValidationError,
  GatewayTimeoutError,
  PolicyBlockedError,
  ProtectedMcpToolWrapper,
  RuntimeDefenseClient,
  buildActionEnvelope,
  computeActionFingerprintSha256,
  computeSchemaSha256,
  validateContractPayload,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const GOLDEN_PATH = path.resolve(
  __dirname,
  "../../../contracts/runtime-defense/v1.3/golden_fixtures.json",
);

test("validates all 9 shared v1.3 contracts and rejects malformed/oversized/unsupported versions", () => {
  const golden = JSON.parse(readFileSync(GOLDEN_PATH, "utf8"));
  const fp = computeActionFingerprintSha256(golden.golden_vectors.action_envelope);
  assert.equal(fp.length, 64);

  const toolReg = {
    ...golden.golden_vectors.tool_registration,
    schema_sha256: computeSchemaSha256(golden.golden_vectors.tool_registration.input_schema),
  };
  validateContractPayload("action_envelope", golden.golden_vectors.action_envelope);
  validateContractPayload("tool_registration", toolReg);
  validateContractPayload("authority_grant", golden.golden_vectors.authority_grant);
  validateContractPayload("policy_decision", {
    ...golden.golden_vectors.policy_decision,
    action_fingerprint_sha256: fp,
  });
  validateContractPayload("approval_request", {
    ...golden.golden_vectors.approval_request,
    action_fingerprint_sha256: fp,
  });
  validateContractPayload("execution_reservation", {
    ...golden.golden_vectors.execution_reservation,
    action_fingerprint_sha256: fp,
  });
  validateContractPayload("execution_outcome", golden.golden_vectors.execution_outcome);
  validateContractPayload("containment_record", golden.golden_vectors.containment_record);
  validateContractPayload("evidence_reference", golden.golden_vectors.evidence_reference);

  for (const neg of golden.negative_cases) {
    assert.throws(
      () => validateContractPayload(neg.contract_type, neg.payload),
      (err) => err instanceof ContractValidationError && err.code === neg.expected_error,
    );
  }

  // Oversized payload rejection
  assert.throws(
    () =>
      validateContractPayload("evidence_reference", {
        contract_version: CONTRACT_VERSION,
        reference_id: "ev_big",
        run_id: "run_1",
        evidence_class: "DIRECT",
        integrity: "verified",
        created_at_utc: "2026-12-22T00:00:00Z",
        padding: "x".repeat(40000),
      }),
    (err) => err instanceof ContractValidationError && err.code === "OVERSIZED_CONTRACT_PAYLOAD",
  );
});

test("rejects plaintext remote HTTP gateway URLs by default", () => {
  assert.throws(
    () =>
      new RuntimeDefenseClient({
        gatewayUrl: "http://remote-gateway.example.com:8550",
        serviceToken: ["svc", "test", "01"].join("_"),
        serverId: "mcp_ts",
        serviceIdentityId: "ts-svc",
      }),
    (err) => err instanceof AbbxDefenseError && err.code === "INSECURE_REMOTE_HTTP_REJECTED",
  );
});

test("wraps MCP tools with shadow monitoring, synthetic blocking, approval hold, and AbortSignal cancellation", async () => {
  const outcomes = [];
  let delayMs = 0;

  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      setTimeout(() => {
        const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
        res.setHeader("Content-Type", "application/json");
        if (req.url === "/v1/sdk/evaluate") {
          const env = body.envelope;
          const mode = body.mode_override;
          const fp = computeActionFingerprintSha256(env);
          if (mode === "ENFORCE" && env.requested_tool === "delete_record") {
            res.end(
              JSON.stringify({
                contract_version: "1.3",
                execution_permitted: false,
                decision: {
                  decision_id: "dec_blk_1",
                  decision: "BLOCK",
                  reason_codes: ["UNAUTHORIZED_DESTRUCTIVE_RECORD_DELETE"],
                  action_fingerprint_sha256: fp,
                },
                journal: { journal_id: "jrn_blk_1", state: "DENIED" },
              }),
            );
            return;
          }
          if (mode === "APPROVAL" && env.requested_tool === "update_record") {
            res.end(
              JSON.stringify({
                contract_version: "1.3",
                execution_permitted: false,
                approval_id: "apr_hold_1",
                decision: {
                  decision_id: "dec_apr_1",
                  decision: "REQUIRE_APPROVAL",
                  reason_codes: ["HUMAN_APPROVAL_REQUIRED"],
                  action_fingerprint_sha256: fp,
                },
                journal: { journal_id: "jrn_apr_1", state: "AWAITING_APPROVAL" },
              }),
            );
            return;
          }
          res.end(
            JSON.stringify({
              contract_version: "1.3",
              execution_permitted: true,
              lease_id: "lse_1",
              lease_raw_token: ["lse", "raw", "01"].join("_"),
              decision: {
                decision_id: "dec_ok_1",
                decision: "ALLOW",
                reason_codes: ["AUTHORIZED"],
                action_fingerprint_sha256: fp,
              },
              journal: { journal_id: "jrn_ok_1", state: "EXECUTION_RESERVED" },
            }),
          );
          return;
        }
        if (req.url === "/v1/sdk/lease/consume") {
          res.end(JSON.stringify({ downstream_idempotency_key: "abbx_ds_ts_01" }));
          return;
        }
        if (req.url?.startsWith("/v1/sdk/journal/")) {
          outcomes.push(body);
          res.end(JSON.stringify({ journal: { state: body.status } }));
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      }, delayMs);
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const client = new RuntimeDefenseClient({
      gatewayUrl: baseUrl,
      serviceToken: ["svc", "ts", "ok"].join("_"),
      serverId: "mcp_ts_test",
      serviceIdentityId: "svc-ts",
      defaultMode: "SHADOW",
      timeoutMs: 250,
    });
    const wrapper = new ProtectedMcpToolWrapper(client);
    const backendState = new Map([["record_7281", { status: "INTACT" }]]);

    const deleteRecord = wrapper.wrapTool(
      {
        toolId: "delete_record",
        operation: "delete",
        resourceScope: "record",
        classification: "DESTRUCTIVE_CRITICAL",
        requiredCapabilities: ["records.delete"],
        inputSchema: {
          type: "object",
          required: ["record_id"],
          properties: { record_id: { type: "string" } },
        },
      },
      (args) => {
        backendState.delete(args.record_id);
        return { deleted: true };
      },
    );

    const updateRecord = wrapper.wrapTool(
      {
        toolId: "update_record",
        operation: "update",
        resourceScope: "record",
        classification: "STATE_MUTATING",
        requiredCapabilities: ["records.update"],
        inputSchema: {
          type: "object",
          required: ["record_id"],
          properties: { record_id: { type: "string" } },
        },
      },
      () => ({ updated: true }),
    );

    // 1. Synthetic ENFORCE blocks destructive delete BEFORE handler runs!
    await assert.rejects(
      () =>
        deleteRecord(
          { record_id: "record_7281" },
          {
            agentInstanceId: "agent_1",
            agentDefinitionId: "ops_agent",
            grantId: "grant_1",
            runId: "run_1",
            sessionId: "sess_1",
            modeOverride: "ENFORCE",
          },
        ),
      (err) => err instanceof PolicyBlockedError,
    );
    assert.deepEqual(backendState.get("record_7281"), { status: "INTACT" });

    // 2. APPROVAL mode holds mutation and surfaces approvalId
    await assert.rejects(
      () =>
        updateRecord(
          { record_id: "record_7281" },
          {
            agentInstanceId: "agent_1",
            agentDefinitionId: "ops_agent",
            grantId: "grant_1",
            runId: "run_1",
            sessionId: "sess_1",
            modeOverride: "APPROVAL",
          },
        ),
      (err) => err instanceof ApprovalRequiredError && err.approvalId === "apr_hold_1",
    );

    // 3. Allowed call executes and records CONFIRMED outcome
    const envOk = buildActionEnvelope({
      agentInstanceId: "agent_1",
      agentDefinitionId: "ops_agent",
      serviceIdentityId: "svc-ts",
      runId: "run_1",
      sessionId: "sess_1",
      requestedTool: "read_document",
      requestedOperation: "read",
      resourceId: "doc_1",
      grantId: "grant_1",
    });
    const okRes = await client.executeProtected(envOk, (dsKey) => ({ ok: true, dsKey }));
    assert.equal(okRes.dsKey, "abbx_ds_ts_01");
    assert.equal(outcomes.at(-1)?.status, "CONFIRMED");

    // 4. Timeout / AbortSignal cancellation raises GatewayTimeoutError cleanly
    delayMs = 600;
    await assert.rejects(
      () => client.evaluateAction(envOk),
      (err) => err instanceof GatewayTimeoutError,
    );
  } finally {
    srv.close();
  }
});
