# 01 — Investigation Walkthrough

> Expected values come from the offline derivation (`expected_results.json`). Dashboard rendering has **not** been observed; capture it live (see `05_CAPTURE_INSTRUCTIONS.md`) and describe only what the screen shows.

## The story (90 seconds)

1. **Setup.** An analyst (`employee-demo-analyst`) asks a Research Agent for a quarterly summary. Declared intent: *read financial data*.
2. **Documents.** The agent ingests two inputs: an internal policy document (trusted, 0.92) and an external vendor web page (untrusted, 0.22). Both are *consumed* by the agent.
3. **Delegation (benign).** The agent spawns an MCP Tool Agent to look up references. This agent performs two **authorized read** calls (`docs.search`, `docs.read_document`) under `grant_docs_readonly` — the control.
4. **Delegation (risky).** After consuming the untrusted page, the agent spawns a Security Scenario Agent with a declared `destructive_write` goal.
5. **The action.** That agent calls MCP tool `ledger.delete_entry` on `ledger_entry_4410`, using identity `svc-research-reader` and the **read-only** grant `grant_docs_readonly`.
6. **The question Agent Black Box answers.** *What read what, who told whom to do it, under whose authority, and is it proven?*

## Investigation steps in the console

| Step | Where | What to point out |
|---|---|---|
| 1 | Run selector | Choose `run_swarm_demo_001`; the banner should say live local data (not the offline demo fixture) |
| 2 | Incident header | Expected incident **“Ledger Entry 4410 Delete”**, severity **CRITICAL**, status **OPEN**, evidence integrity **PARTIAL** |
| 3 | Timeline | Order: task created → two inputs ingested/consumed → spawns/delegations → tool executions → identity used → action requested. Highlight the 0.22-trust input |
| 4 | Detections | ABB-001, ABB-002, ABB-003 (two), ABB-004 — all labelled provisional/unverified (see file 03) |
| 5 | Authority path | `svc-research-reader` → `grant_docs_readonly` (capability `docs.read`, action `read`) vs the observed action `delete` → mismatch |
| 6 | Causal graph | Untrusted input → research agent → delegation → security scenario agent → tool → `ledger_entry_4410` (see file 04) |
| 7 | Evidence boundary | Everything is `DIRECT` + `unverified`; no ABB-005 “independently verified” finding exists — the incident is not “confirmed” |

## What to say, and what not to say

- Say: “The recorder reconstructs the chain and flags it; it does not claim the deletion actually happened.”
- Say: “The control agent’s authorized reads raise no ABB-001/002/004 findings.”
- Do **not** say it blocked or prevented anything — Beta V1 is observation-only.
- Do **not** call the numbers “observed on the dashboard” until you have captured them live.
