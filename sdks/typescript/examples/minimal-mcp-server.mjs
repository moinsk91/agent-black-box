// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

/**
 * Minimal working cooperative Node.js/TypeScript MCP server example
 * protected by `@abbxai/runtime-defense`.
 */
import { ProtectedMcpToolWrapper, RuntimeDefenseClient } from "../dist/index.js";

export function createDemoTypeScriptMcpTools(gatewayUrl, serviceToken) {
  const client = new RuntimeDefenseClient({
    gatewayUrl,
    serviceToken,
    serverId: "mcp_typescript_example",
    serviceIdentityId: "doc-service-ts",
    defaultMode: "SHADOW",
  });
  const wrapper = new ProtectedMcpToolWrapper(client);
  const records = new Map([["rec_101", { id: "rec_101", status: "active" }]]);

  const readDocument = wrapper.wrapTool(
    {
      toolId: "read_document",
      operation: "read",
      resourceScope: "rec",
      classification: "READ_ONLY",
      requiredCapabilities: ["records.read"],
      inputSchema: {
        type: "object",
        required: ["record_id"],
        properties: { record_id: { type: "string" } },
        additionalProperties: false,
      },
    },
    (args, dsKey) => ({
      record: records.get(args.record_id) ?? null,
      downstreamIdempotencyKey: dsKey,
    }),
  );

  return { client, wrapper, records, readDocument };
}
