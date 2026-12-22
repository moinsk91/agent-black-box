# ABBX AI — External Security Review Package (`v1.7.1` / `v2.0.0-rc1` Candidate)

> **Status Disclosure:** This package prepares Agent Black Box (`v2.0.0-rc1` candidate on branch `feature/v1.7.1-release-blocker-resolution`) for an **independent external security assessment (`Mandatory Production Gate G13`)**. **No independent external security audit has occurred to date.** Internal unit, adversarial, and CI validations (`F-01`, `F-01b`, `F-02`..`F-09` = 10 individual findings across 9 numbered v1.7.0 groups, plus `F-10`..`F-13` = 4 individual v1.7.1 findings; 14 individual findings total) must not be represented as external third-party assurance.

---

## 1. Recommended External Assessment Scope

### Priority 1 — Cryptographic & Authentication Boundaries
- `packages/cloudflare_access.py` — RS256 JWKS signature verification (`cryptography` OpenSSL primary + RFC 8017 §8.2.2 fallback), strict base64url canonical check, duplicate JSON key rejection, pinned HTTPS `*.cloudflareaccess.com` JWKS fetcher.
- `packages/runtime_defense/identity_oidc.py` — Signed RS256 agent runtime identity tokens & OIDC human approver verification (`abbx:human_approver`, anti-self-approval, durable `jti` replay ledger, `action_fingerprint_sha256` binding).
- `packages/internal_auth.py` & `apps/api/app/operator_auth.py` — Service-to-service token segregation (`X-AgentBB-Service-Token`) vs. least-privilege read-only operator tokens (`X-ABBX-Operator-Token`), HMAC cursor signing.
- `packages/runtime_defense/production_hardening_v160.py` (`DurableReplayProtector`, `SecretKeyRotationManager`) — Gateway-to-backend HMAC request signing and durable PostgreSQL/SQLite nonce replay protection.

### Priority 2 — Cooperative MCP Policy Enforcement & Execution Journal
- `services/mcp-security-gateway/src/mcp_security_gateway/gateway.py` — JSON-RPC 2.0 parsing, batch/size bounds, `tools/list` untrusted description/annotation sanitization, `OBSERVE`/`SHADOW` noninterference, 2-phase atomic pre-dispatch/post-dispatch lease & journal transactions.
- `packages/runtime_defense/journal.py` — 9-state execution state machine, `SELECT ... FOR UPDATE` lease consumption linearization (`create_started_with_optional_lease_tx`), `OUTCOME_UNKNOWN` preservation without automatic destructive retry, transactional outbox & DLQ.
- `packages/runtime_defense/tool_registry.py` — Canonical JSON Schema SHA-256 drift detection (`TOOL_SCHEMA_FINGERPRINT_DRIFT`) and cross-language canonical serialization parity with `sdks/python` and `sdks/typescript`.

### Priority 3 — Production Lock, Tenant Topology & Swarm Containment
- `ProductionEnforcementLockGuard` (`production_hardening_v160.py`), `is_production()` (`runtime_security.py`), `RuntimeDefenseCoordinator`, `DistributedSwarmOrchestrator`, and `/admin/defense/v1/*` (`defense_api.py` + `BrowserApprovalCsrfGuard`).
- `TenantTopologyIsolationGuard` (`final_validation_v170.py`) & `services/graph-builder/app/store.py` — Verification that unsupported shared multi-tenant configurations fail closed (`HTTP 503`) and cross-tenant queries return `HTTP 403`.
- `packages/runtime_defense/{authority_intelligence,swarm_containment_engine,verified_orchestrator,isolation_network}.py` — Capability attenuation, blast-radius separation (theoretical vs. actual), 13-state verified containment, emergency exclusions, and labeled disposable container/network isolation.

---

## 2. Known Architectural Assumptions & Residual Risks for Reviewers

1. **Configuration-Guarded vs. Artifact-Excluded Production Lock:** Synthetic enforcement modules and `/admin/defense/v1/*` routes ship inside the shared container image (`artifact_level_code_exclusion=False`) and are blocked via multi-signal startup/runtime configuration guards (`configuration_guarded=True`). Software-level guards cannot stop a privileged host/container root administrator who mutates runtime environment variables, source code, or container images.
2. **Single-Tenant Legacy Stores:** Shared-database multi-tenant deployment is `NO-GO` until Neo4j `:Entity` keys and SQLite detection/incident stores are partitioned by `tenant_id` or replaced by tenant-isolated schemas.
3. **Checkpoint Signing Key Custody:** `SignedEvidenceCheckpointLedger` detects database row tampering or tail truncation only if the HMAC key is stored outside the database write domain (e.g., KMS/HSM or separate read-only secret mount).
4. **Cooperative Gateway Assumption:** Agents or tools not routed through `GenericMcpSecurityGateway` (or backends left reachable on unrestricted networks) bypass runtime policy evaluation.

---

## 3. Reproducible Verification Entry Points for Auditors

```bash
# 1. Static production exposure & secret checks
python3 scripts/check_production_exposure.py
gitleaks dir . --redact

# 2. Core security, Cloudflare JWT, v1.5/v1.6/v1.7 adversarial & trust-boundary suites
PYTHONPATH=. pytest -v \
  tests/test_internal_auth.py \
  tests/test_cloudflare_access_auth.py \
  tests/test_v171_pool_liveness.py \
  tests/adversarial/test_v150_adversarial_regression.py \
  tests/adversarial/test_v160_integrated_security_regression.py \
  tests/adversarial/test_v170_final_security_validation.py \
  tests/adversarial/test_v171_release_blocker_resolution.py

# 3. Disposable Linux Docker container/network isolation, actual pg_dump/neo4j-admin DR + failover, and all-image Trivy/SBOM scan
PYTHONPATH=. python3 scripts/verify_ci_container_network_isolation.py
PYTHONPATH=. python3 scripts/verify_ci_actual_db_backup_restore_and_failover.py
PYTHONPATH=. python3 scripts/release_image_inventory_and_scan.py --out-dir /tmp/abbx-image-scans
```
