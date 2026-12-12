# 04 — Causal Graph Presentation

**Expected projection (offline, in-memory graph store — not Neo4j):** 15 nodes, 21 edges.

| Node types | Count |
|---|---|
| Agent | 3 |
| Tool | 3 |
| Input | 2 |
| Resource | 2 |
| Human · Task · Identity · AuthorityGrant · Capability | 1 each |

| Edge types (from the manifest) | Count |
|---|---|
| ACTS_FOR 1 · ALLOWS 1 · ASSIGNED_TO 1 · CONSUMED_BY 2 · CREATED 1 · DELEGATED 2 · GRANTED 1 · INVOKED 3 · RECEIVED_INPUT 2 · SPAWNED 2 · TARGETED 2 · USED_IDENTITY 3 | 21 |

## Simplified storyline to draw (illustration of the scenario; not a screenshot)

```mermaid
flowchart LR
    H["Human: employee-demo-analyst"] --> R["Research Agent: research_agent_01"]
    R --> D1["Input: doc_internal_q3_policy (trust 0.92)"]
    R --> D2["Input: web_vendor_note_synthetic (trust 0.22, untrusted)"]
    R -- spawned/delegated --> M["MCP Tool Agent: mcp_tool_agent_01 (control)"]
    R -- spawned/delegated --> S["Security Scenario Agent: security_scenario_agent_01"]
    M --> T1["Tool: docs.search / docs.read_document"]
    S --> T2["Tool: ledger.delete_entry (mcp_ledger)"]
    T2 -. used identity .-> I["Identity: svc-research-reader"]
    I -. granted .-> G["Grant: grant_docs_readonly (docs.read / read)"]
    T2 --> X["Resource: ledger_entry_4410 (sensitivity 0.92)"]
```

## How to present it

1. Start from the untrusted input node and follow the delegation edges to the tool and resource — the **causal path**.
2. Switch to the **authority path**: identity → grant → capability/action. Point out that the grant allows `read` but the action was `delete`.
3. Show the control branch (MCP Tool Agent) next to the risky branch: same grant, different action, different outcome.
4. State the limit: the graph reconstructs *reported* behaviour; edges are not independent proof that the deletion occurred.

## Presenter checklist

- Use the console’s own labels when speaking; do not rename nodes in post-production.
- If the live graph differs in node/edge counts from 15/21, record both numbers in the capture log — do not edit the video or the manifest to match.
