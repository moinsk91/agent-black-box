# Phase 4 Machine-Speed Containment — Canonical Source Audit & Gap Analysis

**Project:** Agent Black Box (ABBX AI) · **Branch:** `feature/runtime-defense-foundation` · **License:** Apache-2.0

> **Scope Disclosure:** This document audits existing containment-related code in the Agent Black Box repository against the original four-phase strategic architecture and assesses Phase 3 detection trust-readiness prior to introducing the experimental `ABBX Runtime Defense Engine` (`OBSERVE` and `SHADOW` modes only).

---

## 1. Original Four-Phase Strategic Architecture

| Strategic Phase | Architectural Role | Current Repository Status (`v1.1.0-rc1`) |
| :--- | :--- | :--- |
| **Phase 1: Causal Agent Security Graph** | Normalize agent/MCP/OTel telemetry into `SecurityEvent` v0.1 and project causal lineage (`Task -> Input -> Agent -> Tool -> Resource -> State`) into Neo4j. | **Implemented and tested** (`packages/schemas`, `packages/causal_graph`, `services/graph-builder`). |
| **Phase 2: Transitive Authority Engine** | Model `HumanPrincipal`, `Identity`, `AuthorityGrant`, `Capability`, and `ResourceScope` across multi-hop delegations; flag scope/intent mismatches (`ABB-003`). | **Implemented and tested** (post-facto detection & graph path queries; not general pre-execution enforcement). |
| **Phase 3: Swarm Intelligence Engine** | Evaluate 13 structural multi-agent coordination, convergence, knowledge-transfer, and exfiltration-qualification assessments over Neo4j run graphs. | **Implemented and tested** (`services/swarm-engine`; explicitly labeled `DERIVED` and `"Not scored"`). |
| **Phase 4: Machine-Speed Containment** | Restrict agent capabilities, freeze unauthorized delegation, revoke compromised identities, block unauthorized tool execution, isolate suspicious swarm clusters, and preserve forensic evidence. | **Largely Not Implemented** (only a single-tool synthetic demo evaluator exists in `services/accounting-mcp`, disabled by default). |

---

## 2. Existing Containment Primitive Inventory & Classification

Every existing containment-related model, policy primitive, authority rule, enforcement interface, audit record, and safeguard in the codebase has been audited and classified using the five required readiness tiers:

1. **Implemented and tested**
2. **Implemented but unvalidated**
3. **Simulation only**
4. **Placeholder**
5. **Not implemented**

| Component / File | Capability / Primitive | Classification | Source Evidence & Audit Notes |
| :--- | :--- | :--- | :--- |
| `packages/schemas/security_event_v01.py` | `EventType.CONTAINMENT_DECISION` & `EventType.CONTAINMENT_ENFORCED` canonical event types | **Implemented and tested** | Validated Pydantic schema (`ContainmentContext`) enforcing `decision in {"allow", "block"}`, `mode in {"observe", "enforce"}`, `enforced: bool`, `reason_codes`, and `source_detection_ids`. Does not yet model `SHADOW`, `FLAG`, or `REQUIRE_APPROVAL`. |
| `packages/schemas/security_event_v01.py` | `PolicyContext` & `AuthorityContext` schemas | **Implemented and tested** | Tested in `apps/api/test_events.py` for recording observed transfer policy evidence (`allow`/`deny`) and authority grants (`capability_ids`, `allowed_actions`, `resource_scopes`). |
| `services/accounting-mcp/app/containment.py` | `DeterministicContainmentEvaluator` & `qualify_trusted_detection_quorum` (`ABB-001` + `ABB-004`, `OPEN`, `confidence >= 0.80`) | **Simulation only** *(single synthetic demo tool)* | Unit-tested in `services/accounting-mcp/test_accounting_mcp.py`, but hardcoded specifically to the synthetic `accounting.delete_invoice` MCP demo tool (`MCP_CONTAINMENT_MODE=disabled` by default). Not a reusable multi-tool policy engine. |
| `services/accounting-mcp/app/service.py` | `HttpDetectionSignalProvider` polling `detection-engine` (`/v1/runs/{run_id}/detections`) during `delete_invoice` | **Implemented but unvalidated** *(for production scale)* | Polls asynchronous post-ingest detections (`wait_seconds=0.75`, `poll_seconds=0.05`). Subject to race conditions if normalizer/detection-engine queue latency exceeds `0.75s`. |
| `scripts/preflight_config.py` & `.env.example` | `ABB_CONTAINMENT_DEFAULT_MODE=observe` configuration guardrail | **Implemented and tested** | Preflight check raises a `HIGH` safety issue if `ABB_CONTAINMENT_DEFAULT_MODE != "observe"`. However, no central runtime policy service reads this variable yet (`Placeholder` at runtime). |
| `apps/dashboard/lib/data.ts` & `DashboardClient.tsx` | Containment evidence panel rendering `containment.decision` / `containment.enforced` events | **Implemented and tested** | Accurately displays observed `mode`, `decision`, `enforced`, `reason_codes`, and `"Containment NOT OBSERVED"` when absent. |
| `apps/dashboard/components/DashboardClient.tsx` | Sidebar `"Policies"` navigation item (`ENV ONLY` disabled badge) | **Placeholder** | Explicitly disabled in UI; no policy bundle store, conflict detector, or simulation API exists. |
| General Platform | Pre-execution `SHADOW` mode (`ALLOW` / `FLAG` / `REQUIRE_APPROVAL` / `BLOCK`) across arbitrary tools | **Not implemented** *(addressed in Batches 8–9 on this branch)* | Existing `ContainmentContext` only supports binary `allow`/`block` and `observe`/`enforce`. |
| General Platform | Restrict agent capabilities dynamically at runtime | **Not implemented** | Requires cooperative runtime/MCP gateway capability token attenuation. |
| General Platform | Freeze unauthorized multi-agent delegation | **Not implemented** | Delegations are recorded post-facto (`agent.delegated`); no pre-delegation interceptor exists. |
| General Platform | Revoke compromised agent or service identities | **Not implemented** | `AuthorityContext` has no expiration/revocation check in `v1.0.0`/`v1.1.0`; external IdP cooperation is required for real credential revocation. |
| General Platform | Isolate suspicious multi-agent swarm clusters | **Not implemented** | `swarm-engine` produces read-only `DERIVED` structural qualifications only. |
| `apps/api`, `services/collector`, `apps/cli` (`export`) | Preserve forensic evidence with provenance & SHA-256 manifests | **Implemented and tested** | Durable collector SQLite spool, PostgreSQL `security_events`, hash-chained demo audit, `/operator/v1/runs/{id}/provenance`, and `abbx export` bundles. |

---

## 3. Original Containment Objectives — Gap Matrix

| Original Phase 4 Objective | Existing Coverage | Architectural Gap | Required Foundation |
| :--- | :--- | :--- | :--- |
| **1. Restrict agent capabilities** | None (static env vars on `accounting-mcp` only). | No typed pre-execution action envelope or dynamic capability/tool policy evaluator. | Typed `PreExecutionActionEnvelope` + versioned `DefensePolicyBundle` with sensitive-tool tiers. |
| **2. Freeze unauthorized delegation** | Post-facto `ABB-002` / `ABB-003` detections. | Delegation lineage (`parent -> child` intent drift) is not evaluated prior to tool execution. | Deterministic delegation-lineage & declared-intent check inside `RuntimeDefenseEngine`. |
| **3. Revoke compromised identities** | Static `grant_id` recording in telemetry. | No grant expiration (`expires_at`), revocation list, or spoofed-identity rejection. | Pre-execution identity verification, grant expiration, and revocation evaluation. |
| **4. Block unauthorized tool execution** | Demo-only `delete_invoice` hook (`disabled` by default). | Asynchronous detection polling introduces TOCTOU and latency races; lacks `REQUIRE_APPROVAL` and `FLAG` tiers. | Synchronous deterministic pre-execution evaluator tested in `SHADOW` mode first. |
| **5. Isolate suspicious swarm clusters** | Read-only `swarm-engine` `DERIVED` signals. | Swarm signals lack numeric risk calibration and real-world false-positive baselines. | Treat swarm coordination flags as corroborating escalation signals (`REQUIRE_APPROVAL`) in `SHADOW` mode, never sole autonomous `BLOCK` triggers. |
| **6. Preserve forensic evidence** | Canonical store + CLI SHA-256 export. | Counterfactual shadow policy decisions (`what would have happened` + latency + rule IDs) need structured audit records. | Deterministic `RuntimeDefenseAuditRecord` preserving `simulated_only=True`, `enforced=False`, latency, and evidence provenance. |

---

## 4. Phase 3 Detection & Swarm Trust-Readiness Assessment

Before connecting any detection or swarm signal to active blocking, its epistemic trustworthiness must be evaluated honestly:

1. **Corroborated Deterministic Detections (`VERIFIED`):**
   - When `ABB-001` (untrusted input) and `ABB-003`/`ABB-004` (authority mismatch / destructive action) are backed by verified MCP gateway metadata and independent backend state checks, confidence is high, **provided evaluation happens synchronously before execution** rather than polling post-execution events.
2. **Uncorroborated SDK / OTel Detections (`PROVISIONAL_UNVERIFIED` / `PARTIAL`):**
   - Spans ingested via OpenTelemetry (`DIRECT`, `integrity="unverified"`) are self-reported by the instrumented agent process. A compromised agent runtime could omit or spoof spans, while benign multi-step workflows can trigger heuristic patterns.
   - **Readiness Verdict:** **NOT READY for autonomous `BLOCK` enforcement.** Uncertain or unverified telemetry scores must never automatically convert into live `BLOCK` actions; at most they justify `FLAG` or `REQUIRE_APPROVAL` in `SHADOW` evaluation.
3. **Phase 3 Swarm Intelligence Qualifications (`DERIVED`):**
   - `services/swarm-engine` evaluates structural graph patterns (target convergence, knowledge transfer, collective exploration). As documented across the UI and CLI, swarm assessments are `DERIVED` structural projections (`swarmRisk: "Not scored"`) and do **not** establish malicious intent on their own.
   - **Readiness Verdict:** **OBSERVATION / SHADOW CORROBORATION ONLY.** Swarm signals are suitable for escalating a sensitive action to `REQUIRE_APPROVAL` during `SHADOW` simulation (or `BLOCK` only when paired with a deterministic unauthorized data-transfer or authority-mismatch rule), never as a standalone autonomous kill-switch.

---

## 5. Architectural Decision for Batches 8–10

Based on this audit:
1. Keep platform `v1.1.0` strictly **observation-only** (`feature/v1.1.0-integration` contains zero experimental enforcement code).
2. Build `packages/runtime_defense` (`ABBX Runtime Defense Engine`) on `feature/runtime-defense-foundation` supporting **only** `OBSERVE` (default) and `SHADOW` (counterfactual policy evaluation with `simulated_only=True`, `enforced=False`), while keeping `APPROVAL` and `ENFORCE` explicitly locked (`ModeUnavailableError`).
3. Validate rule precedence, policy conflict detection, missing/unverified evidence handling, replay detection, untrusted-input immunity, latency, and false-positive/false-negative rates across the 15 controlled synthetic scenarios before any future phase considers live MCP gateway wiring.
