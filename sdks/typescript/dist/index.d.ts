export declare const CONTRACT_VERSION = "1.3";
export declare const MAX_CONTRACT_PAYLOAD_BYTES = 32768;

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

export declare class AbbxDefenseError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}
export declare class ContractValidationError extends AbbxDefenseError {}
export declare class PolicyBlockedError extends AbbxDefenseError {
  readonly decisionId?: string;
  readonly reasonCodes: string[];
  readonly journalId?: string;
  constructor(
    message: string,
    opts?: { decisionId?: string; reasonCodes?: string[]; journalId?: string },
  );
}
export declare class ApprovalRequiredError extends AbbxDefenseError {
  readonly approvalId: string;
  readonly decisionId?: string;
  readonly actionFingerprintSha256: string;
  readonly reasonCodes: string[];
  constructor(
    message: string,
    opts: {
      approvalId: string;
      decisionId?: string;
      actionFingerprintSha256?: string;
      reasonCodes?: string[];
    },
  );
}
export declare class LeaseValidationError extends AbbxDefenseError {}
export declare class GatewayTimeoutError extends AbbxDefenseError {}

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

export declare function canonicalizeValue(value: unknown): unknown;
export declare function canonicalizeJsonString(value: unknown): string;
export declare function computeSchemaSha256(inputSchema?: Record<string, unknown>): string;
export declare function computeActionFingerprintSha256(envelope: ActionEnvelopePayload): string;
export declare function validateContractPayload<T extends Record<string, unknown>>(
  contractType: string,
  payload: T,
): T;
export declare function buildActionEnvelope(input: {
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
}): ActionEnvelopePayload;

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

export declare class RuntimeDefenseClient {
  readonly gatewayUrl: string;
  readonly serverId: string;
  readonly serviceIdentityId: string;
  readonly defaultMode: OperatingMode;
  constructor(config: RuntimeDefenseClientConfig);
  evaluateAction(
    envelope: ActionEnvelopePayload,
    opts?: {
      modeOverride?: OperatingMode;
      approvalId?: string;
      isDestructive?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<EvaluationResponse>;
  executeProtected<TResult>(
    envelope: ActionEnvelopePayload,
    handler: (downstreamIdempotencyKey: string) => Promise<TResult> | TResult,
    opts?: {
      isDestructive?: boolean;
      modeOverride?: OperatingMode;
      approvalId?: string;
      signal?: AbortSignal;
    },
  ): Promise<TResult>;
}

export declare class ProtectedMcpToolWrapper {
  readonly registrations: Map<string, Record<string, unknown>>;
  constructor(client: RuntimeDefenseClient);
  wrapTool<TArgs extends Record<string, unknown>, TOut>(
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
  ) => Promise<TOut>;
}
