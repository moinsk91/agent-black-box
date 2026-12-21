// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

import { createHash, randomBytes } from "node:crypto";

export const CONTRACT_VERSION = "1.3" as const;
export const MAX_CONTRACT_PAYLOAD_BYTES = 32768;

export type OperatingMode = "OBSERVE" | "SHADOW" | "APPROVAL" | "ENFORCE";
export type ToolClassification =
  | "READ_ONLY"
  | "STATE_MUTATING"
  | "DESTRUCTIVE_CRITICAL"
  | "EXTERNAL_DATA_EGRESS";
export type DecisionVerdict =
  | "ALLOW"
  | "FLAG"
  | "REQUIRE_APPROVAL"
  | "BLOCK"
  | "OBSERVED_ONLY";

export class AbbxDefenseError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "AbbxDefenseError";
    this.code = code;
  }
}

export class ContractValidationError extends AbbxDefenseError {
  constructor(code: string, message: string) {
    super(code, message);
    this.name = "ContractValidationError";
  }
}

export class PolicyBlockedError extends AbbxDefenseError {
  public readonly decisionId?: string;
  public readonly reasonCodes: string[];
  public readonly journalId?: string;
  constructor(
    message: string,
    opts?: { decisionId?: string; reasonCodes?: string[]; journalId?: string },
  ) {
    super("ABBX_POLICY_BLOCKED", message);
    this.name = "PolicyBlockedError";
    this.decisionId = opts?.decisionId;
    this.reasonCodes = opts?.reasonCodes ?? [];
    this.journalId = opts?.journalId;
  }
}

export class ApprovalRequiredError extends AbbxDefenseError {
  public readonly approvalId: string;
  public readonly decisionId?: string;
  public readonly actionFingerprintSha256: string;
  public readonly reasonCodes: string[];
  constructor(
    message: string,
    opts: {
      approvalId: string;
      decisionId?: string;
      actionFingerprintSha256?: string;
      reasonCodes?: string[];
    },
  ) {
    super("ABBX_APPROVAL_REQUIRED", message);
    this.name = "ApprovalRequiredError";
    this.approvalId = opts.approvalId;
    this.decisionId = opts.decisionId;
    this.actionFingerprintSha256 = opts.actionFingerprintSha256 ?? "";
    this.reasonCodes = opts.reasonCodes ?? [];
  }
}

export class LeaseValidationError extends AbbxDefenseError {
  constructor(message: string) {
    super("LEASE_CONSUME_REJECTED", message);
    this.name = "LeaseValidationError";
  }
}

export class GatewayTimeoutError extends AbbxDefenseError {
  constructor(message: string) {
    super("GATEWAY_TIMEOUT_OR_ABORTED", message);
    this.name = "GatewayTimeoutError";
  }
}

const CONTRACT_REQUIRED_FIELDS: Record<string, readonly string[]> = {
  action_envelope: [
    "contract_version",
    "action_id",
    "agent_identity",
    "run_id",
    "session_id",
    "requested_tool",
    "requested_operation",
    "resource_id",
    "authority_scope",
    "policy_version",
    "request_timestamp",
    "idempotency_key",
  ],
  tool_registration: [
    "contract_version",
    "server_id",
    "tool_id",
    "schema_sha256",
    "input_schema",
    "operation",
    "resource_scope",
    "classification",
    "required_capabilities",
    "policy_id",
    "registration_version",
    "trust_provenance",
  ],
  authority_grant: [
    "contract_version",
    "grant_id",
    "issuer_id",
    "subject_identity_id",
    "capabilities",
    "allowed_tools",
    "allowed_operations",
    "resource_scopes",
    "status",
    "issued_at_utc",
    "expires_at_utc",
  ],
  policy_decision: [
    "contract_version",
    "decision_id",
    "action_id",
    "operating_mode",
    "decision",
    "simulated_only",
    "enforced",
    "policy_id",
    "policy_version",
    "action_fingerprint_sha256",
    "reason_codes",
    "evidence_posture",
  ],
  approval_request: [
    "contract_version",
    "approval_id",
    "decision_id",
    "action_id",
    "requested_by_agent",
    "requested_tool",
    "requested_operation",
    "resource_id",
    "action_fingerprint_sha256",
    "status",
    "expires_at_utc",
  ],
  execution_reservation: [
    "contract_version",
    "journal_id",
    "action_id",
    "decision_id",
    "downstream_idempotency_key",
    "action_fingerprint_sha256",
    "state",
    "is_destructive",
    "auto_retry_permitted",
    "reservation_expires_at_utc",
  ],
  execution_outcome: [
    "contract_version",
    "journal_id",
    "action_id",
    "decision_id",
    "state",
    "backend_mutated",
    "outcome_summary",
    "completed_at_utc",
  ],
  containment_record: [
    "contract_version",
    "containment_id",
    "run_id",
    "target_type",
    "target_id",
    "action_type",
    "status",
    "containment_scope",
    "synthetic_only",
  ],
  evidence_reference: [
    "contract_version",
    "reference_id",
    "run_id",
    "evidence_class",
    "integrity",
    "created_at_utc",
  ],
};

const CONTRACT_ENUMS: Record<string, readonly string[]> = {
  "tool_registration.classification": [
    "READ_ONLY",
    "STATE_MUTATING",
    "DESTRUCTIVE_CRITICAL",
    "EXTERNAL_DATA_EGRESS",
  ],
  "authority_grant.status": ["ACTIVE", "SUSPENDED", "REVOKED"],
  "policy_decision.operating_mode": ["OBSERVE", "SHADOW", "APPROVAL", "ENFORCE"],
  "policy_decision.decision": [
    "ALLOW",
    "FLAG",
    "REQUIRE_APPROVAL",
    "BLOCK",
    "OBSERVED_ONLY",
  ],
  "approval_request.status": [
    "PENDING",
    "APPROVED",
    "REJECTED",
    "EXPIRED",
    "CANCELLED",
    "CONSUMED",
  ],
  "execution_reservation.state": [
    "RECEIVED",
    "AUTHORIZED",
    "AWAITING_APPROVAL",
    "EXECUTION_RESERVED",
    "EXECUTION_STARTED",
    "EXECUTION_CONFIRMED",
    "EXECUTION_FAILED",
    "OUTCOME_UNKNOWN",
    "DENIED",
  ],
  "containment_record.status": ["ACTIVE", "RESUMED", "ADVISORY"],
};

export function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      sorted[key] = canonicalizeValue(record[key]);
    }
    return sorted;
  }
  return value;
}

export function canonicalizeJsonString(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

export function computeSchemaSha256(
  inputSchema?: Record<string, unknown>,
): string {
  const target =
    inputSchema && Object.keys(inputSchema).length > 0
      ? inputSchema
      : { type: "object" };
  return createHash("sha256")
    .update(canonicalizeJsonString(target), "utf8")
    .digest("hex");
}

export interface ActionEnvelopePayload {
  contract_version: string;
  action_id: string;
  agent_identity: {
    agent_instance_id: string;
    agent_definition_id: string;
    service_identity_id?: string | null;
    identity_verified?: boolean;
    spoofing_detected?: boolean;
  };
  run_id: string;
  session_id: string;
  requested_tool: string;
  requested_operation: string;
  resource_id: string;
  delegation_lineage?: Array<Record<string, unknown>>;
  authority_scope: {
    grant_id: string;
    issuer_id: string;
    subject_identity_id: string;
    allowed_tools?: string[];
    allowed_operations?: string[];
    resource_scopes?: string[];
    allowed_destinations?: string[];
    revoked?: boolean;
  };
  policy_version: string;
  request_timestamp: string;
  idempotency_key: string;
  destination_classification?: "internal" | "external";
  data_classification?: "public" | "internal" | "confidential" | "restricted";
  validated_parameters?: Record<string, string | number | boolean>;
}

export function computeActionFingerprintSha256(
  envelope: ActionEnvelopePayload,
): string {
  const agent = envelope.agent_identity ?? ({} as ActionEnvelopePayload["agent_identity"]);
  const auth = envelope.authority_scope ?? ({} as ActionEnvelopePayload["authority_scope"]);
  const params = envelope.validated_parameters ?? {};
  const material: Record<string, unknown> = {
    agent_instance_id: agent.agent_instance_id ?? null,
    service_identity_id: agent.service_identity_id ?? null,
    run_id: envelope.run_id ?? null,
    session_id: envelope.session_id ?? null,
    requested_tool: envelope.requested_tool ?? null,
    requested_operation: envelope.requested_operation ?? null,
    resource_id: envelope.resource_id ?? null,
    grant_id: auth.grant_id ?? null,
    destination_classification: envelope.destination_classification ?? "internal",
    data_classification: envelope.data_classification ?? "internal",
  };
  if (Object.keys(params).length > 0) {
    const sortedParams: Record<string, unknown> = {};
    for (const k of Object.keys(params).sort()) {
      sortedParams[k] = params[k];
    }
    material.validated_parameters = sortedParams;
  }
  return createHash("sha256")
    .update(canonicalizeJsonString(material), "utf8")
    .digest("hex");
}

export function validateContractPayload<T extends Record<string, unknown>>(
  contractType: string,
  payload: T,
): T {
  const required = CONTRACT_REQUIRED_FIELDS[contractType];
  if (!required) {
    throw new ContractValidationError(
      "UNKNOWN_CONTRACT_TYPE",
      `Unknown contract type: ${contractType}`,
    );
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new ContractValidationError(
      "MALFORMED_CONTRACT_OBJECT",
      "Contract payload must be a JSON object.",
    );
  }
  const byteLen = Buffer.byteLength(canonicalizeJsonString(payload), "utf8");
  if (byteLen > MAX_CONTRACT_PAYLOAD_BYTES) {
    throw new ContractValidationError(
      "OVERSIZED_CONTRACT_PAYLOAD",
      `Contract payload (${byteLen} bytes) exceeds ${MAX_CONTRACT_PAYLOAD_BYTES} bytes.`,
    );
  }
  if (payload.contract_version !== CONTRACT_VERSION) {
    throw new ContractValidationError(
      "UNSUPPORTED_CONTRACT_VERSION",
      `Unsupported contract_version ${String(payload.contract_version)}; expected ${CONTRACT_VERSION}.`,
    );
  }
  for (const field of required) {
    if (!(field in payload) || payload[field] === undefined || payload[field] === null) {
      throw new ContractValidationError(
        "MISSING_REQUIRED_CONTRACT_FIELD",
        `Contract ${contractType} missing required field '${field}'.`,
      );
    }
  }
  for (const [enumKey, allowed] of Object.entries(CONTRACT_ENUMS)) {
    const [ct, fname] = enumKey.split(".");
    if (ct === contractType && !allowed.includes(String(payload[fname]))) {
      throw new ContractValidationError(
        "INVALID_CONTRACT_ENUM_VALUE",
        `Invalid ${fname}=${String(payload[fname])} in ${contractType}.`,
      );
    }
  }
  return payload;
}

export function buildActionEnvelope(input: {
  agentInstanceId: string;
  agentDefinitionId: string;
  serviceIdentityId: string;
  runId: string;
  sessionId: string;
  requestedTool: string;
  requestedOperation: string;
  resourceId: string;
  grantId: string;
  issuerId?: string;
  policyVersion?: string;
  validatedParameters?: Record<string, string | number | boolean>;
  destinationClassification?: "internal" | "external";
  dataClassification?: "public" | "internal" | "confidential" | "restricted";
  actionId?: string;
  idempotencyKey?: string;
  requestTimestamp?: string;
}): ActionEnvelopePayload {
  const dest = input.destinationClassification ?? "internal";
  const payload: ActionEnvelopePayload = {
    contract_version: CONTRACT_VERSION,
    action_id: input.actionId ?? `act_ts_${randomBytes(8).toString("hex")}`,
    agent_identity: {
      agent_instance_id: input.agentInstanceId,
      agent_definition_id: input.agentDefinitionId,
      service_identity_id: input.serviceIdentityId,
      identity_verified: true,
      spoofing_detected: false,
    },
    run_id: input.runId,
    session_id: input.sessionId,
    requested_tool: input.requestedTool,
    requested_operation: input.requestedOperation,
    resource_id: input.resourceId,
    delegation_lineage: [],
    authority_scope: {
      grant_id: input.grantId,
      issuer_id: input.issuerId ?? "abbx-control-plane",
      subject_identity_id: input.serviceIdentityId,
      allowed_tools: [input.requestedTool],
      allowed_operations: [input.requestedOperation],
      resource_scopes: [input.resourceId.split("_")[0]],
      allowed_destinations: [dest],
      revoked: false,
    },
    policy_version: input.policyVersion ?? "2026.12.v1",
    request_timestamp: input.requestTimestamp ?? new Date().toISOString(),
    idempotency_key: input.idempotencyKey ?? `idem_ts_${randomBytes(7).toString("hex")}`,
    destination_classification: dest,
    data_classification: input.dataClassification ?? "internal",
    validated_parameters: input.validatedParameters ?? {},
  };
  validateContractPayload("action_envelope", payload as unknown as Record<string, unknown>);
  return payload;
}

export interface RuntimeDefenseClientConfig {
  gatewayUrl?: string;
  serviceToken: string;
  serverId: string;
  serviceIdentityId: string;
  transportCallerId?: string;
  defaultMode?: OperatingMode;
  timeoutMs?: number;
  allowInsecureRemoteHttp?: boolean;
}

export interface EvaluationResponse {
  execution_permitted: boolean;
  decision: Record<string, unknown>;
  journal: Record<string, unknown>;
  lease_id?: string | null;
  lease_raw_token?: string | null;
  approval_id?: string | null;
}

export class RuntimeDefenseClient {
  public readonly gatewayUrl: string;
  public readonly serverId: string;
  public readonly serviceIdentityId: string;
  public readonly defaultMode: OperatingMode;
  private readonly serviceToken: string;
  private readonly transportCallerId: string;
  private readonly timeoutMs: number;

  constructor(config: RuntimeDefenseClientConfig) {
    const rawUrl = (config.gatewayUrl ?? "http://127.0.0.1:8550").replace(/\/+$/, "");
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
    if (parsed.protocol !== "https:" && !isLoopback && !config.allowInsecureRemoteHttp) {
      throw new AbbxDefenseError(
        "INSECURE_REMOTE_HTTP_REJECTED",
        `Plaintext HTTP gateway URL ${rawUrl} is forbidden for remote hosts; use HTTPS.`,
      );
    }
    this.gatewayUrl = rawUrl;
    this.serviceToken = config.serviceToken;
    this.serverId = config.serverId;
    this.serviceIdentityId = config.serviceIdentityId;
    this.transportCallerId = config.transportCallerId ?? "mcp-sdk-gateway-client";
    this.defaultMode = config.defaultMode ?? "OBSERVE";
    this.timeoutMs = Math.max(50, config.timeoutMs ?? 5000);
  }

  private async postJson<T>(
    path: string,
    body: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("timeout")), this.timeoutMs);
    const onExternalAbort = () => controller.abort(signal?.reason ?? new Error("aborted"));
    if (signal) {
      if (signal.aborted) {
        clearTimeout(timer);
        throw new GatewayTimeoutError("Request aborted before dispatch.");
      }
      signal.addEventListener("abort", onExternalAbort, { once: true });
    }
    try {
      const resp = await fetch(`${this.gatewayUrl}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-AgentBB-Service-Token": this.serviceToken,
          "X-AgentBB-Transport-Caller": this.transportCallerId,
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      if (!resp.ok) {
        const errText = await resp.text();
        throw new AbbxDefenseError(`GATEWAY_HTTP_${resp.status}`, errText.slice(0, 256));
      }
      return (await resp.json()) as T;
    } catch (err) {
      if (err instanceof AbbxDefenseError) {
        throw err;
      }
      if ((err as Error)?.name === "AbortError" || controller.signal.aborted) {
        throw new GatewayTimeoutError("Gateway request timed out or was cancelled via AbortSignal.");
      }
      throw new AbbxDefenseError("GATEWAY_UNREACHABLE", String(err));
    } finally {
      clearTimeout(timer);
      if (signal) {
        signal.removeEventListener("abort", onExternalAbort);
      }
    }
  }

  public async evaluateAction(
    envelope: ActionEnvelopePayload,
    opts?: {
      modeOverride?: OperatingMode;
      approvalId?: string;
      isDestructive?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<EvaluationResponse> {
    validateContractPayload("action_envelope", envelope as unknown as Record<string, unknown>);
    return this.postJson<EvaluationResponse>(
      "/v1/sdk/evaluate",
      {
        contract_version: CONTRACT_VERSION,
        server_id: this.serverId,
        service_identity_id: this.serviceIdentityId,
        mode_override: opts?.modeOverride ?? this.defaultMode,
        approval_id: opts?.approvalId ?? null,
        is_destructive: opts?.isDestructive ?? false,
        envelope,
      },
      opts?.signal,
    );
  }

  public async executeProtected<TResult>(
    envelope: ActionEnvelopePayload,
    handler: (downstreamIdempotencyKey: string) => Promise<TResult> | TResult,
    opts?: {
      isDestructive?: boolean;
      modeOverride?: OperatingMode;
      approvalId?: string;
      signal?: AbortSignal;
    },
  ): Promise<TResult> {
    const evalOut = await this.evaluateAction(envelope, opts);
    const dec = evalOut.decision;
    const jrnId = String(evalOut.journal.journal_id);
    const decId = String(dec.decision_id);

    if (!evalOut.execution_permitted) {
      const reasons = Array.isArray(dec.reason_codes) ? (dec.reason_codes as string[]) : [];
      if (dec.decision === "REQUIRE_APPROVAL" && evalOut.approval_id) {
        throw new ApprovalRequiredError(
          `Action held for human approval (${evalOut.approval_id})`,
          {
            approvalId: evalOut.approval_id,
            decisionId: decId,
            actionFingerprintSha256: String(dec.action_fingerprint_sha256 ?? ""),
            reasonCodes: reasons,
          },
        );
      }
      throw new PolicyBlockedError(
        `Action blocked by runtime defense policy: ${reasons.join(",")}`,
        { decisionId: decId, reasonCodes: reasons, journalId: jrnId },
      );
    }

    let dsKey: string;
    try {
      const consumed = await this.postJson<{ downstream_idempotency_key: string }>(
        "/v1/sdk/lease/consume",
        {
          contract_version: CONTRACT_VERSION,
          server_id: this.serverId,
          service_identity_id: this.serviceIdentityId,
          envelope,
          journal_id: jrnId,
          lease_id: evalOut.lease_id ?? null,
          lease_raw_token: evalOut.lease_raw_token ?? null,
        },
        opts?.signal,
      );
      dsKey = consumed.downstream_idempotency_key;
    } catch (err) {
      throw new LeaseValidationError(String(err));
    }

    try {
      const out = await handler(dsKey);
      await this.postJson(
        `/v1/sdk/journal/${jrnId}/outcome`,
        {
          contract_version: CONTRACT_VERSION,
          decision_id: decId,
          status: "CONFIRMED",
          summary: "TS_SDK_PROTECTED_CALL_CONFIRMED",
          backend_mutated: Boolean(opts?.isDestructive),
        },
      );
      return out;
    } catch (err) {
      const isAmbiguous = (err as Error)?.name === "TimeoutError" || String(err).includes("OUTCOME_UNKNOWN");
      await this.postJson(`/v1/sdk/journal/${jrnId}/outcome`, {
        contract_version: CONTRACT_VERSION,
        decision_id: decId,
        status: isAmbiguous ? "OUTCOME_UNKNOWN" : "FAILED",
        summary: isAmbiguous ? `AMBIGUOUS_TIMEOUT:${String(err)}` : `DOWNSTREAM_ERROR:${String(err)}`,
        backend_mutated: false,
      });
      throw err;
    }
  }
}

export class ProtectedMcpToolWrapper {
  private readonly client: RuntimeDefenseClient;
  public readonly registrations: Map<string, Record<string, unknown>> = new Map();

  constructor(client: RuntimeDefenseClient) {
    this.client = client;
  }

  public wrapTool<TArgs extends Record<string, unknown>, TOut>(
    spec: {
      toolId: string;
      operation: string;
      resourceScope: string;
      classification: ToolClassification;
      requiredCapabilities: string[];
      inputSchema: Record<string, unknown>;
      policyId?: string;
    },
    handler: (args: TArgs, downstreamIdempotencyKey: string) => Promise<TOut> | TOut,
  ): (
    args: TArgs,
    ctx: {
      agentInstanceId: string;
      agentDefinitionId: string;
      grantId: string;
      runId: string;
      sessionId: string;
      modeOverride?: OperatingMode;
      approvalId?: string;
      signal?: AbortSignal;
    },
  ) => Promise<TOut> {
    const reg = validateContractPayload("tool_registration", {
      contract_version: CONTRACT_VERSION,
      server_id: this.client.serverId,
      tool_id: spec.toolId,
      schema_sha256: computeSchemaSha256(spec.inputSchema),
      input_schema: spec.inputSchema,
      operation: spec.operation,
      resource_scope: spec.resourceScope,
      classification: spec.classification,
      required_capabilities: spec.requiredCapabilities,
      policy_id: spec.policyId ?? "abbx-default-shadow-policy",
      registration_version: 1,
      trust_provenance: "typescript_sdk_explicit_binding",
    });
    this.registrations.set(spec.toolId, reg);

    return async (args, ctx) => {
      const resId = String(
        args.resource_id ?? args.record_id ?? args.doc_id ?? `${spec.resourceScope}_default`,
      );
      const flatParams: Record<string, string | number | boolean> = {};
      for (const [k, v] of Object.entries(args)) {
        if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
          flatParams[k] = v;
        }
      }
      const env = buildActionEnvelope({
        agentInstanceId: ctx.agentInstanceId,
        agentDefinitionId: ctx.agentDefinitionId,
        serviceIdentityId: this.client.serviceIdentityId,
        runId: ctx.runId,
        sessionId: ctx.sessionId,
        requestedTool: spec.toolId,
        requestedOperation: spec.operation,
        resourceId: resId,
        grantId: ctx.grantId,
        validatedParameters: flatParams,
      });
      return this.client.executeProtected(
        env,
        (dsKey) => handler(args, dsKey),
        {
          isDestructive: spec.classification !== "READ_ONLY",
          modeOverride: ctx.modeOverride,
          approvalId: ctx.approvalId,
          signal: ctx.signal,
        },
      );
    };
  }
}
